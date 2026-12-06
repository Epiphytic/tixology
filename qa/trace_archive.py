#!/usr/bin/env python3
"""Supervise local collection from one explicitly enrolled Tixology trace ring."""

import argparse
from contextlib import closing, contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import signal
import sqlite3
import stat
import subprocess
import sys
import time


DATABASE = "evidence.sqlite"
MAX_PAGES = 131072  # 512 MiB at 4096 bytes per page
DAY_MS = 86400000


def now_ms():
    return time.time_ns() // 1000000


@contextmanager
def archive_directory(path, create):
    path = path.expanduser().absolute()
    if create or path.exists():
        # Resolve the parent before checking Git; the archive directory itself
        # must be a real directory owned by the collector's user.
        check_path = path if path.is_dir() else path.parent
        check_path = check_path.resolve(strict=True)
        git = subprocess.run(
            ["git", "-C", str(check_path), "rev-parse", "--is-inside-work-tree",
             "--is-inside-git-dir"], text=True, capture_output=True, timeout=10,
            env={key: val for key, val in os.environ.items() if not key.startswith("GIT_")},
        )
        if git.returncode == 0 or (check_path / ".git").exists():
            raise ValueError("archive must be outside a Git checkout")
        if "not a git repository" not in git.stderr:
            raise ValueError("could not confirm archive location is outside Git")
        if create:
            path.mkdir(mode=0o700, exist_ok=True)
    with closing_fd(os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)) as directory:
        info = os.fstat(directory)
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("archive requires a user-owned directory with mode 0700")
        fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if any(os.path.lexists(path / (DATABASE + suffix)) for suffix in ("-wal", "-shm")):
            raise ValueError("archive requires SQLite rollback-journal mode")
        for name in (DATABASE, DATABASE + "-journal"):
            try:
                info = (path / name).lstat()
            except FileNotFoundError:
                continue
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
                raise ValueError("archive files must be private regular files")
        yield path / DATABASE


@contextmanager
def closing_fd(descriptor):
    try:
        yield descriptor
    finally:
        os.close(descriptor)


def purge(path):
    path.unlink(missing_ok=True)
    path.with_name(DATABASE + "-journal").unlink(missing_ok=True)


def open_db(path, create):
    mode = "rwc" if create else "rw"
    return sqlite3.connect(f"{path.as_uri()}?mode={mode}", uri=True)


def setup(db, retain_days):
    db.execute("PRAGMA page_size = 4096")
    db.execute(f"PRAGMA max_page_count = {MAX_PAGES}")
    db.executescript("""
        CREATE TABLE IF NOT EXISTS events (
            id TEXT PRIMARY KEY,
            kind TEXT NOT NULL,
            recorded_ms INTEGER NOT NULL,
            metadata TEXT NOT NULL,
            prompt TEXT
        );
        CREATE TABLE IF NOT EXISTS checkpoint (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            data TEXT NOT NULL
        );
    """)
    if db.execute("SELECT data FROM checkpoint").fetchone() is None:
        with db:
            save(db, {"expires_ms": now_ms() + retain_days * DAY_MS, "gaps": {}})


def load(db):
    return json.loads(db.execute("SELECT data FROM checkpoint").fetchone()[0])


def save(db, state):
    db.execute("INSERT OR REPLACE INTO checkpoint VALUES (1, ?)", (json.dumps(state),))


def note_gap(state, kind):
    state["gaps"][kind] = state["gaps"].get(kind, 0) + 1


def fetch(args, cursor):
    command = [args.tix, "--origin", args.origin, "--project", args.project,
               "trace", "archive-batch"]
    if cursor is not None:
        command.extend(["--after", cursor])
    for delay in (0.05, 0.1, 0.2, 0.4, 0):
        result = subprocess.run(command, capture_output=True, timeout=10, check=False)
        if result.returncode != 0:
            raise ValueError("trace archive-batch failed; verify the selected CLI and trace scope")
        batch = json.loads(result.stdout)
        if batch.get("format") != 1:
            raise ValueError("unsupported trace archive batch format")
        if not batch.get("busy"):
            return batch
        if delay:
            time.sleep(delay)
    raise ValueError("trace source remained busy over five attempts")


def collect_page(db, args):
    state = load(db)
    batch = fetch(args, state.get("cursor"))
    if state.get("scope", batch["scope"]) != batch["scope"]:
        raise ValueError("archive is bound to a different trace source")
    if "scope" not in state and batch["generation"] is None:
        raise ValueError("enable the trace source before starting a new archive")
    if "scope" in state and batch["generation"] != state["generation"]:
        note_gap(state, "generation_changed")
    if not batch["cursor_found"] and not state.get("cursor_missing"):
        note_gap(state, "cursor_missing")
    if "scope" not in state and batch["evicted"]:
        note_gap(state, "initial_evictions")
    old_dropped = state.get("dropped")
    if batch["dropped"] is None:
        if old_dropped is not None or "scope" not in state:
            note_gap(state, "drop_counter_unavailable")
    elif batch["dropped"] > (old_dropped or 0):
        note_gap(state, "source_dropped")
    if any(batch[k] is not None and state.get(k) is not None and batch[k] < state[k]
           for k in ("dropped", "evicted")):
        note_gap(state, "loss_counter_reset")
    sequence = state.get("sequence") if batch["cursor_found"] else None
    with db:
        for row in batch["rows"]:
            if sequence is not None and row["sequence"] != sequence + 1:
                note_gap(state, "sequence_discontinuity")
            if row["event"] is None:
                note_gap(state, "unreadable_event")
            else:
                if row["event"]["kind"] == "prompt" and row["prompt"] is None:
                    note_gap(state, "prompt_missing")
                db.execute(
                    "INSERT INTO events VALUES (?, ?, ?, ?, ?) ON CONFLICT (id) DO NOTHING",
                    (row["id"], row["event"]["kind"], row["recorded_ms"],
                     json.dumps(row["event"], separators=(",", ":")), row["prompt"]),
                )
            sequence = row["sequence"]
            state.update(cursor=row["id"], sequence=sequence)
        # A missing cursor in an empty ring stays missing until a new row
        # arrives. Suppress repeated reports for the same missing window.
        state.update(
            scope=batch["scope"], generation=batch["generation"], dropped=batch["dropped"],
            evicted=batch["evicted"], polled_ms=now_ms(),
            cursor_missing=not batch["cursor_found"] and not batch["rows"],
        )
        if not batch["more"]:
            state["caught_up_ms"] = state["polled_ms"]
        save(db, state)
    return batch["more"]


TASK_OUTCOMES = {
    "claim": {"accepted"},
    "resume": {"accepted", "resume"},
    "completion": {"accepted", "acknowledged"},
}


def report(db, state):
    counts = dict(db.execute("SELECT kind, count(*) FROM events GROUP BY kind ORDER BY kind"))
    first, last = db.execute("SELECT min(recorded_ms), max(recorded_ms) FROM events").fetchone()
    tasks = {}
    unlinked = 0
    for metadata, in db.execute(
        "SELECT metadata FROM events WHERE kind IN ('claim', 'resume', 'completion')"
    ):
        event = json.loads(metadata)
        kind = event["kind"]
        if event.get("outcome") not in TASK_OUTCOMES[kind]:
            continue
        ticket, generation = event.get("ticket_id"), event.get("claim_generation")
        if not ticket or not generation:
            unlinked += 1
            continue
        key = tuple(hashlib.sha256(json.dumps([state["scope"], role, identifier])
                                   .encode()).hexdigest()
                    for role, identifier in (("ticket", ticket), ("claim", generation)))
        task = tasks.setdefault(key, {"ticket": key[0], "generation": key[1],
                                     "claim_ms": None, "resume_ms": None,
                                     "completion_ms": None, "confirmations": 0})
        endpoint = kind + "_ms"
        timestamp = event.get("finished_ms" if kind == "completion" else "started_ms")
        if timestamp is None:
            timestamp = event.get("started_ms" if kind == "completion" else "finished_ms")
        if timestamp is not None and (task[endpoint] is None or timestamp < task[endpoint]):
            task[endpoint] = timestamp
        if kind == "completion":
            task["confirmations"] += 1
    for task in tasks.values():
        start, end = task["claim_ms"], task["completion_ms"]
        task["claim_to_completion_ms"] = (
            end - start if start is not None and end is not None and end >= start else None
        )
    return {
        "format": 1,
        "events": sum(counts.values()),
        "by_kind": counts,
        "task_timelines": [tasks[key] for key in sorted(tasks)],
        "coverage": {
            "gaps": state["gaps"],
            "host_gap_events": counts.get("gap", 0),
            "first_recorded_ms": first,
            "last_recorded_ms": last,
            "last_caught_up_ms": state.get("caught_up_ms"),
            "source_dropped": state.get("dropped"),
            "source_evicted": state.get("evicted"),
            "source_enabled_at_last_poll": state.get("generation") is not None,
            "unlinked_task_events": unlinked,
            "unobserved_events": None,
            "queue_ms": None,
            "active_ms": None,
        },
        "expires_ms": state["expires_ms"],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True, type=Path)
    subcommands = parser.add_subparsers(dest="mode", required=True)
    collector = subcommands.add_parser("collect", help="copy new records into the local archive")
    collector.add_argument("--origin", required=True)
    collector.add_argument("--project", required=True)
    collector.add_argument("--tix", default="tix")
    collector.add_argument("--retain-days", type=int, default=45)
    collector.add_argument("--interval", type=float, default=5)
    collector.add_argument("--once", action="store_true")
    subcommands.add_parser("report", help="summarize archived metadata after stopping collection")
    subcommands.add_parser("purge", help="delete this archive after stopping collection")
    args = parser.parse_args()
    collect = args.mode == "collect"
    if collect and not (1 <= args.retain_days <= 90 and 0.5 <= args.interval <= 60):
        parser.error("retention must be 1–90 days; interval must be 0.5–60 seconds")

    stopped = False

    def stop(_signal, _frame):
        nonlocal stopped
        stopped = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    os.umask(0o077)
    os.environ["LC_ALL"] = "C"
    with archive_directory(args.archive, create=collect) as path:
        if args.mode == "purge":
            purge(path)
            return
        with closing(open_db(path, create=collect)) as db:
            if collect:
                setup(db, args.retain_days)
            while not stopped and now_ms() < load(db)["expires_ms"]:
                if args.mode == "report":
                    print(json.dumps(report(db, load(db)), indent=2))
                    return
                more = collect_page(db, args)
                if not more:
                    if args.once:
                        return
                    time.sleep(args.interval)
            if stopped:
                return
        purge(path)
        raise ValueError("archive expired and was purged")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, sqlite3.Error, subprocess.SubprocessError) as error:
        sys.exit(f"trace archive: {error}")
