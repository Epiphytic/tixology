"""Report scoped retrospective reviews, decisions and measured outcomes."""

import argparse
import json
import os
from pathlib import Path
import plistlib
import re
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from retrospective_wake import supervisor, history
import retrospective_findings as filing
import retrospective_measure as measure
from retrospective_history import number
from blocker_review import require, task_id

REPO = "https://github.com/Epiphytic/tixology"
SUCCESS = {"reviewed", "unchanged", "empty"}


def health(state, now):
    last = state.get("scheduled_last", {})
    if not last and state.get("last", {}).get("lane") == "scheduled":
        last = state["last"]
    if not last:
        return "unknown" if state else "never_run"
    if now >= state.get("due", last["checked"]) + last.get(
        "cadence", 3600
    ) and now >= last["checked"] + last.get("cadence", 3600):
        return "stalled"
    status = last["status"]
    if status in SUCCESS:
        return "healthy"
    return (
        status
        if status in ("failed", "budget", "retry", "collecting", "access-changed")
        else "in_progress"
    )


def build(
    state,
    batches,
    ledger,
    read,
    scope,
    now,
    *,
    since=0,
    until=None,
    phase=None,
    fetch=None,
):
    require(since >= 0 and (until is None or until > since))
    selected = None
    if phase:
        task_id(dict(id=phase))
        selected = {
            task_id(i)
            for p in supervisor.pages(
                read, "list", "--phase", phase, "--include-completed", "--json"
            )
            for i in p["items"]
        }
    visible = {}

    def authorize(key):
        if key not in visible:
            task_id(dict(id=key))
            item = read("status", key)
            require(task_id(item) == key)
            visible[key] = item["status"]
        return visible[key]

    summaries = []
    observations = {}
    costs = []
    partial = False
    filtered = False
    seen = set()
    for b in sorted(batches, key=lambda b: b["checked"]):
        at = number(b["checked"])
        if at < since or until is not None and at >= until:
            filtered = True
            continue
        key = b["batch"]
        require(key not in seen and re.fullmatch("[a-f0-9]{64}", key))
        seen.add(key)
        all_tasks = set(b["coverage"])
        tasks = all_tasks if selected is None else all_tasks & selected
        if not tasks:
            filtered = True
            continue
        for task in sorted(tasks):
            authorize(task)
        full = tasks == all_tasks
        partial |= not full
        costs.append(
            dict(
                batch=key,
                report=dict(findings=[]),
                model_calls=b["model_calls"],
                review_tokens=ledger.get("review_tokens", {}).get(key),
            )
        )
        cutoff = number(b["cutoff"])
        lookback = b.get("lookback")
        summaries.append(
            dict(
                batch=key,
                checked=at,
                window=[
                    cutoff - number(lookback) if lookback is not None else None,
                    cutoff,
                ],
                tasks=sorted(tasks),
                gaps=sorted(t for t in tasks if b["coverage"][t]),
                skipped=len(tasks) - number(b["eligible"]) if full else None,
                excluded=len(b["report"]["excluded"]) if full else None,
            )
        )
        for (op, category), refs in filing.collect([b]).items():
            problem = op + "/" + category
            for task, ref, _ in refs:
                require(task in all_tasks and re.fullmatch("[a-f0-9]{64}", ref))
                if task in tasks:
                    observations.setdefault(problem, {}).setdefault(
                        (task, ref), set()
                    ).add(key)

    fixes = []
    targets = {}
    for f in ledger.get("fixes", []):
        op, category = f["problem"].split("/")
        require(
            op in history.OPERATIONS | {"tix", "harness"}
            and category in filing.review.FIX
        )
        if (
            selected is not None
            and f["problem"] not in observations
            and f["ticket"] not in selected
            and not any(r["task"] in selected for r in f["attempts"])
        ):
            filtered = True
            continue
        authorize(f["ticket"])
        targets[f["problem"]] = f["ticket"]
        if selected is not None and any(
            r["task"] not in selected for r in f["attempts"]
        ):
            partial = True
            continue
        fixes.append(f)
    findings = []
    for problem, refs in sorted(observations.items()):
        decision = ledger.get("decisions", {}).get(problem, {})
        ticket = decision.get("ticket", targets.get(problem))
        action = decision.get("action", "linked" if ticket else "unresolved")
        require(
            action in ("unresolved", "linked", "duplicate", "rejected")
            and (ticket or action in ("unresolved", "rejected"))
        )
        grouped = {}
        for (task, ref), keys in sorted(refs.items()):
            kind = action
            if action in ("duplicate", "rejected") and not keys.intersection(
                decision["batches"]
            ):
                kind = "unresolved"
            grouped.setdefault(kind, []).append(
                dict(task=task, ref=ref, batches=sorted(keys))
            )
        for kind, evidence in grouped.items():
            target = ticket if kind == action else None
            findings.append(
                dict(
                    problem=problem,
                    action=kind,
                    ticket=target,
                    status=authorize(target) if target else None,
                    evidence=evidence,
                )
            )

    attempts = {r["task"] for f in fixes for r in f["attempts"]}
    require(len(attempts) <= 50)
    for task in attempts:
        authorize(task)
    snapshots = [filing.snapshot(scope, fetch or read, t) for t in sorted(attempts)]
    # Only compute metrics here. Recurrence filing is a separate writer operation.
    outcomes = []
    verified = []
    merges = {}
    for fix in fixes:
        try:
            pr = number(fix["pr"])
            merges[pr] = measure.pull_request(pr)
            verified.append(fix)
        except (subprocess.SubprocessError, OSError, ValueError, KeyError, TypeError):
            partial = True
            outcomes.append(
                dict(
                    ticket=fix["ticket"],
                    problem=fix["problem"],
                    status="merge_unavailable",
                    metrics={},
                    pr_url=f"{REPO}/pull/{pr}",
                    merge=None,
                )
            )
    result = measure.measure(verified, snapshots, costs, merges.__getitem__, None)
    for item in result["results"]:
        row = {
            k: item[k]
            for k in (
                "ticket",
                "problem",
                "pr_url",
                "merge",
                "status",
                "metrics",
                "samples",
                "eligible",
                "excluded",
                "adopted_us",
            )
            if k in item
        }
        version = item["version"]
        if version:
            require(re.fullmatch(r"v?[0-9]+\.[0-9]+\.[0-9]+", version))
            row["release"] = REPO + "/releases/tag/v" + version.lstrip("v")
        outcomes.append(row)
    cost = result["cost"]
    if any(b["skipped"] is None for b in summaries):
        cost.update(calls=None, tokens=None)
    last = state.get("scheduled_last", {})
    if not last and state.get("last", {}).get("lane") == "scheduled":
        last = state["last"]
    scan = None
    if (
        "coverage" in last
        and since <= last["checked"]
        and (until is None or last["checked"] < until)
    ):
        coverage = last["coverage"]
        keys = set(coverage) if selected is None else selected.intersection(coverage)
        for t in sorted(keys):
            authorize(t)
        if keys or not coverage and selected is None:
            scan = dict(
                scanned=len(keys),
                gap_count=sum(bool(coverage[t]) for t in keys),
                skipped=(
                    len(keys) - number(last["eligible"])
                    if keys == set(coverage) and "eligible" in last
                    else None
                ),
            )
    empty = scan is not None and last["status"] == "empty"
    return dict(
        last_scan=scan,
        generated=now,
        phase=phase,
        since=since,
        until=until,
        health=health(state, now),
        last_check=last.get("checked"),
        last_success=state.get("scheduled_success"),
        next_due=state.get("due"),
        lookback=last.get("lookback"),
        daily_calls=state.get("calls") if state.get("day") == now // 86400 else 0,
        result=(
            "findings"
            if findings
            else "no_findings" if summaries or empty else "no_batches"
        ),
        batches=summaries,
        findings=findings,
        fixes=outcomes,
        cost=cost,
        partial=partial,
        net_tokens=(
            result["net_tokens"] if fixes and not partial and not filtered else None
        ),
    )


def render(data):
    lines = [
        f"Reviewer {data['health']} | {data['result']} | phase {data['phase'] or 'all'}",
        f"Last check {data['last_check']} | last success {data['last_success']} | next due {data['next_due']} | lookback {data['lookback']} s",
        f"Latest scan {data['last_scan']}",
        f"Daily calls {data['daily_calls']} | selected calls {data['cost']['calls']} | review tokens {data['cost']['tokens']} | net tokens {data['net_tokens']} | partial {data['partial']}",
    ]
    for b in data["batches"]:
        lines.append(
            f"Batch {b['batch']} reviewed at {b['checked']} window {b['window']} | scanned {len(b['tasks'])} | gaps {b['gaps']} | skipped {b['skipped']} | excluded {b['excluded']}"
        )
    for f in data["findings"]:
        lines.append(f"{f['problem']} {f['action']} {f['ticket']} {f['status']}")
        lines.extend(
            f"  {e['task']} {e['ref']} batches {e['batches']}" for e in f["evidence"]
        )
    for f in data["fixes"]:
        lines.append(
            f"{f['ticket']} {f['status']} {f['pr_url']} {f['merge']} {f.get('release','')}"
        )
        for key, m in f["metrics"].items():
            lines.append(
                f"  {key} {m['outcome']} {m['before']['rate']} -> {m['after']['rate']} (n={m['before']['n']}/{m['after']['n']})"
            )
    return "\n".join(lines)


def history_reader(cfg):
    command = [
        cfg["tix"],
        "--profile",
        cfg["profile"],
        "--origin",
        supervisor.ORIGIN,
        "--project",
        supervisor.PROJECT,
    ]
    deadline = time.monotonic() + 270

    def fetch(*args):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise history.Gap("read_failed")
        return history.cli(
            *args,
            command=command,
            env=supervisor.environment(),
            timeout=min(remaining, 30),
        )

    return fetch


def load(root, args):
    cfg = filing.private(root / "config.json")
    read = supervisor.reader(root, cfg)
    scope = dict(
        origin=supervisor.ORIGIN, project=supervisor.PROJECT, public_key=cfg["signer"]
    )
    folder = root / "retrospectives" / history.digest(scope)
    for path in (folder.parent, folder):
        require(not path.is_symlink())
    state = (
        filing.private(folder / "progress.json")
        if (folder / "progress.json").exists()
        else {}
    )
    batches = []
    for path in folder.glob("batch-*.json"):
        batch = filing.private(path)
        require(path.name == "batch-" + batch["batch"] + ".json")
        batches.append(batch)
    ledger = filing.private(args.ledger) if args.ledger else {}
    now = int(time.time())
    return build(
        state,
        batches,
        ledger,
        read,
        scope,
        now,
        since=args.since if args.since is not None else max(0, now - 30 * 86400),
        until=args.until,
        phase=args.phase,
        fetch=history_reader(cfg),
    )


def publish(root, args, write):
    require(root.stat().st_uid == os.getuid() and not root.stat().st_mode & 0o077)
    try:
        data = load(root, args)
    except Exception:
        if write:
            supervisor.save(root / "report.json", dict(error="report unavailable"))
        raise
    if write:
        supervisor.save(root / "report.json", data)
    return data


def job(root, options):
    spec = supervisor.job(root, 3600)
    spec.update(
        Label="org.epiphytic.tixology.retrospective-report",
        StartCalendarInterval=dict(Minute=5),
        Umask=63,
        ProgramArguments=[
            sys.executable,
            "-I",
            "-B",
            str(Path(__file__).resolve()),
            "--root",
            str(root),
            "--publish",
            *options,
        ],
        StandardErrorPath=str(root / "report.log"),
    )
    return spec


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root", required=True, type=Path, help="Private blocker supervisor directory"
    )
    parser.add_argument(
        "--ledger", type=Path, help="Private decisions and HR05 measurement manifest"
    )
    parser.add_argument("--phase", help="Current Tix phase ID of the source tickets")
    parser.add_argument(
        "--since",
        type=int,
        help="Inclusive review epoch in seconds (default last 30 days)",
    )
    parser.add_argument("--until", type=int, help="Exclusive review epoch in seconds")
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--json", action="store_true", help="Print machine-readable output"
    )
    group.add_argument(
        "--publish", action="store_true", help="Replace private report.json atomically"
    )
    group.add_argument(
        "--plist",
        action="store_true",
        help="Print hourly launchd job for a stable checkout",
    )
    args = parser.parse_args()
    root = args.root.resolve()
    if args.plist:
        options = []
        if args.ledger:
            options.extend(["--ledger", str(args.ledger.absolute())])
        for k in ("phase", "since", "until"):
            if getattr(args, k) is not None:
                options.extend(["--" + k, str(getattr(args, k))])
        sys.stdout.buffer.write(plistlib.dumps(job(root, options)))
        return
    try:
        data = publish(root, args, args.publish)
        if not args.publish:
            print(json.dumps(data, sort_keys=True) if args.json else render(data))
    except Exception:
        raise SystemExit(
            "Report unavailable. Check reader access, private inputs and filters."
        ) from None


if __name__ == "__main__":
    main()
