"""Wake a separate read-only retrospective supervisor from a stable checkout."""

import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import plistlib
import sqlite3
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[1] / "integrations/native-pool")]
import blocker_review as supervisor
import retrospective_history as history
import retrospective_review as review


class Exhausted(Exception):
    pass


def evidence_keys(row):
    return {
        history.digest(
            [e["task"], e["ref"], row["operation"], row["category"], row["competing"]]
        )
        for e in row["evidence"]
    }


def tick(
    root,
    now,
    collect,
    model,
    *,
    enabled=True,
    cadence=3600,
    lookback=30 * 86400,
    size=10,
    budget=8,
    tickets=(),
    dry=False,
    authorize=None
):
    supervisor.require(
        0 < size <= 50
        and len(tickets) <= size
        and cadence >= 600
        and lookback > 0
        and budget >= 0
    )
    if not enabled:
        return dict(status="disabled")
    with supervisor.lock(root) as acquired:
        if not acquired:
            return dict(status="busy")
        path = root / "progress.json"
        state = json.loads(path.read_text()) if path.exists() else {}
        lane = "manual" if tickets else "scheduled"
        if not dry and not tickets and now < state.get("due", 0):
            return dict(status="early")
        day = now // 86400
        if day > state.get("day", -1):
            state.update(day=day, calls=0)
        summary = dict(checked=now, lane=lane, cadence=cadence, lookback=lookback)

        def record(status):
            result = dict(summary, status=status, daily_calls=state["calls"])
            if not dry:
                state["last"] = result
                if not tickets:
                    state["scheduled_last"] = result
                    if status in ("reviewed", "unchanged", "empty"):
                        state["scheduled_success"] = now
                supervisor.save(path, state)
            return result

        def finish(status):
            if not tickets:
                state.update(cursor=pending["next"], due=(now // cadence + 1) * cadence)
            if "rows" in pending:
                state["seen"] = sorted(
                    set(state.get("seen", []))
                    | set().union(*(evidence_keys(row) for row in pending["rows"]))
                )
            state.pop(lane, None)
            return record(status)

        try:
            pending = None if dry else state.get(lane)
            if pending and list(tickets) != pending["tickets"]:
                return record("manual-pending")
            if not pending:
                cursor = None if tickets else state.get("cursor")
                data, following = collect(cursor, size, tickets)
                coverage = {s["task"]: s["gaps"] for s in data}
                summary.update(coverage=coverage, scanned=len(data))
                retries = state.setdefault(lane + "_retries", {})
                failed = {
                    s["task"]
                    for s in data
                    if any(
                        g.endswith(("read_failed", "status_changed", ":stalled"))
                        for g in s["gaps"]
                    )
                }
                retries = {key: retries.get(key, 0) + 1 for key in failed}
                state[lane + "_retries"] = retries
                if any(count < 3 for count in retries.values()):
                    return record("retry")
                if any(g.endswith(":more_pages") for s in data for g in s["gaps"]):
                    return record("collecting")
                snapshots = []
                for s in data:
                    if not s.get("status") or (
                        not tickets and s["status"] != "completed"
                    ):
                        continue
                    events = [
                        e
                        for e in s["events"]
                        if (now - lookback) * 1000000 <= e["time_us"] <= now * 1000000
                        and (e.get("signals") or e["kind"] == "command_execution")
                    ]
                    if events:
                        snapshots.append(
                            dict(task=s["task"], events=events, gaps=s["gaps"])
                        )
                snapshots.sort(key=lambda s: s["task"])
                groups, gaps = review.candidates(snapshots)
                seen = set(state.get("seen", []))
                rows = [review.summarize(k, groups[k], gaps) for k in sorted(groups)]
                summary.update(groups=len(groups), eligible=len(snapshots))
                if dry:
                    return dict(record("dry-run"), preview=rows)
                rows = [row for row in rows if evidence_keys(row) - seen]
                pending = dict(
                    tickets=list(tickets),
                    next=following,
                    snapshots=[{"task": s["task"]} for s in snapshots],
                    rows=rows,
                    gaps=gaps,
                    coverage=coverage,
                    batch=history.digest(rows),
                    answers={},
                    calls=0,
                    cutoff=now,
                    lookback=lookback,
                    groups=len(groups),
                )
                if not groups:
                    return finish("empty")
                if not rows:
                    return finish("unchanged")
                state[lane] = pending
            summary.update(
                batch=pending["batch"],
                lookback=pending.get("lookback"),
                coverage=pending["coverage"],
                groups=pending["groups"],
                scanned=len(pending["coverage"]),
                eligible=len(pending["snapshots"]),
            )
            report_path = root / ("batch-" + pending["batch"] + ".json")
            if report_path.exists():
                return finish("unchanged")
            if authorize:
                try:
                    authorize(pending["snapshots"])
                except history.Gap as error:
                    if str(error) not in ("unavailable", "archived", "status_changed"):
                        raise
                    state.pop(lane, None)
                    return record("access-changed")

            def classify(prompt):
                key = history.digest(prompt.decode())
                if key in pending["answers"]:
                    return json.dumps(pending["answers"][key])
                if state["calls"] >= budget:
                    raise Exhausted
                state["calls"] += 1
                pending["calls"] += 1
                record("reserved")
                return model(prompt)

            def checkpoint(prompt, decisions):
                pending["answers"][history.digest(prompt.decode())] = decisions
                record("reviewing")

            report = review.analyze_rows(
                pending["rows"], pending["gaps"], classify, checkpoint
            )
            supervisor.save(
                report_path,
                dict(
                    summary,
                    report=report,
                    model_calls=pending["calls"],
                    cutoff=pending["cutoff"],
                ),
            )
            return finish("reviewed")
        except Exhausted:
            return record("budget")
        except Exception:
            record("failed")
            raise


def job(root, options):
    spec = supervisor.job(root, 3600)
    spec.update(
        Label="org.epiphytic.tixology.retrospective-review",
        ProgramArguments=[
            sys.executable,
            "-I",
            "-B",
            str(Path(__file__).resolve()),
            "--root",
            str(root),
            *options,
        ],
        StandardErrorPath=str(root / "retrospective.log"),
        StandardOutPath=str(root / "retrospective.log"),
    )
    return spec


def scheduled_tasks(items):
    return [
        supervisor.task_id(row)
        for row in items
        if not row["title"].startswith("[tix-retrospective]")
    ]


def run(args):
    root = args.root.resolve()
    supervisor.require(
        root.stat().st_uid == os.getuid() and not root.stat().st_mode & 0o077
    )
    config = json.loads((root / "config.json").read_text())
    scope = dict(
        project=supervisor.PROJECT,
        origin=supervisor.ORIGIN,
        public_key=config["signer"],
    )
    state = root / "retrospectives" / history.digest(scope)
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.environ["PATH"] = (
        str(Path(config["claude"]).parent) + os.pathsep + os.environ["PATH"]
    )
    command = [
        config["tix"],
        "--profile",
        config["profile"],
        "--origin",
        scope["origin"],
        "--project",
        scope["project"],
    ]
    deadline = time.monotonic() + 270

    def fetch(*parts):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise history.Gap("read_failed")
        return history.cli(
            *parts,
            command=command,
            env=supervisor.environment(),
            timeout=min(remaining, 30)
        )

    def collect(cursor, size, tickets):
        supervisor.reader(root, config)
        following = None
        if not tickets:
            suffix = ["--cursor", cursor] if cursor else []
            page = fetch(
                "list", "--status", "completed", "--json", "--limit", str(size), *suffix
            )
            tickets = scheduled_tasks(page["items"])
            following = page["next_cursor"]
            supervisor.require(
                len(tickets) <= size
                and (
                    following is None
                    or isinstance(following, str)
                    and following
                    and following != cursor
                )
            )
        with closing(
            sqlite3.connect(":memory:" if args.dry_run else state / "history.sqlite")
        ) as db:
            return [
                history.scan(db, scope, task, fetch, pages=20 if args.dry_run else 2)
                for task in tickets
            ], following

    def authorize(snapshots):
        supervisor.reader(root, config)
        for s in snapshots:
            current = fetch("status", s["task"])
            if current["id"] != s["task"] or (
                not args.tickets and current["status"] != "completed"
            ):
                raise history.Gap("status_changed")

    return tick(
        state,
        int(time.time()),
        collect,
        review.classify,
        enabled=args.enabled or args.dry_run or bool(args.tickets),
        cadence=args.cadence,
        size=args.size,
        budget=args.budget,
        lookback=args.lookback,
        tickets=tuple(dict.fromkeys(args.tickets)),
        dry=args.dry_run,
        authorize=authorize,
    )


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root", required=True, type=Path, help="Private blocker supervisor directory"
    )
    parser.add_argument("--enabled", action="store_true", help="Enable scheduled reads")
    parser.add_argument(
        "--plist", action="store_true", help="Print a separate launchd job"
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview coverage without model calls or cursor changes",
    )
    parser.add_argument(
        "--cadence", type=int, default=3600, help="Seconds between scheduled batches"
    )
    parser.add_argument(
        "--lookback",
        type=int,
        default=30 * 86400,
        help="Age limit for evidence in seconds",
    )
    parser.add_argument(
        "--size", type=int, default=10, help="Tickets per batch (1 to 50)"
    )
    parser.add_argument(
        "--budget", type=int, default=8, help="Maximum reviewer calls per UTC day"
    )
    parser.add_argument(
        "tickets", nargs="*", help="Explicit task IDs for manual backfill"
    )
    args = parser.parse_args()
    if args.plist:
        if args.tickets or args.dry_run:
            parser.error("Use --plist only for scheduled runs")
        options = ["--enabled"] if args.enabled else []
        for key in ("cadence", "lookback", "size", "budget"):
            options.extend(["--" + key, str(getattr(args, key))])
        sys.stdout.buffer.write(plistlib.dumps(job(args.root.resolve(), options)))
    else:
        print(json.dumps(run(args), sort_keys=True))


if __name__ == "__main__":
    main()
