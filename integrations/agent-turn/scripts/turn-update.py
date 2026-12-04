#!/usr/bin/env python3
"""Deliver a host Stop event to the ticket that was claimed before launch."""

import argparse
from contextlib import closing
import fcntl
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys
import time

from tix_command import tix_binary


def identifier(fields, key):
    value = fields.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"missing {key}")
    return value


def host_turn(event):
    if event.get("hook_event_name") == "Stop":
        if "turn_id" in event:
            return "Codex", "codex:" + identifier(event, "turn_id")
        session = identifier(event, "session_id")
        prompt = identifier(event, "prompt_id")
        return "Claude Code", f"claude:{session}:{prompt}"
    if event.get("hookEventName") == "Stop":
        if event.get("fullyIdle") is not True or event.get("error"):
            return None
        session = identifier(event, "conversationId")
        log = Path(identifier(event, "transcriptPath")).expanduser()
        if not log.is_absolute() or not log.is_file():
            raise ValueError("Antigravity transcript is unavailable")
        # executionNum counts attempts in a turn. Anchor to the user input
        # instead, including when the user sends the same text twice.
        latest = None
        with log.open(encoding="utf-8") as stream:
            for line in stream:
                step = json.loads(line)
                if step.get("type") == "USER_INPUT":
                    latest = step
        if latest is None or type(latest.get("step_index")) is not int:
            raise ValueError("Antigravity transcript has no user input step")
        created = identifier(latest, "created_at")
        index = latest["step_index"]
        return "Antigravity", f"antigravity:{session}:{index}:{created}"
    raise ValueError("expected a host Stop event")


def bind_outbox(database, binding, profile):
    with database:
        database.execute("BEGIN IMMEDIATE")
        database.execute("CREATE TABLE IF NOT EXISTS binding (value TEXT NOT NULL)")
        database.execute("""
            CREATE TABLE IF NOT EXISTS updates (
                turn_id TEXT PRIMARY KEY,
                payload TEXT NOT NULL,
                state TEXT,
                delivery TEXT NOT NULL DEFAULT 'pending'
            )
        """)
        identity = json.dumps([profile, binding], sort_keys=True)
        entry = database.execute("SELECT value FROM binding").fetchone()
        if entry is None:
            database.execute("INSERT INTO binding VALUES (?)", (identity,))
        elif entry[0] != identity:
            raise ValueError("outbox belongs to a different claim or profile")


def enqueue(database, binding, host, turn_id):
    payload = {
        **binding, "turn_id": turn_id,
        "comment": os.environ.get("TIXOLOGY_TURN_COMMENT") or f"{host} turn finished.",
    }
    with database:
        database.execute("BEGIN IMMEDIATE")
        state = os.environ.get("TIXOLOGY_TURN_STATE")
        if state and not database.execute("SELECT 1 FROM updates WHERE state IS NOT NULL").fetchone():
            payload["state"] = state
        database.execute(
            "INSERT OR IGNORE INTO updates (turn_id, payload, state) VALUES (?, ?, ?)",
            (turn_id, json.dumps(payload), payload.get("state")),
        )


def deliver(database, lock_path):
    binary = tix_binary()
    with lock_path.open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("Another hook is delivering. This update is pending.", file=sys.stderr)
            return 1
        return send_pending(database, binary)


def send_pending(database, binary):
    deadline = time.monotonic() + 12
    rejected = False
    while time.monotonic() < deadline:
        row = database.execute("""
            SELECT turn_id, payload, state FROM updates
            WHERE delivery = 'pending' ORDER BY rowid LIMIT 1
        """).fetchone()
        if row is None:
            return int(rejected)
        turn_id, payload, state = row
        # The delivery lock serializes CLI calls while SQLite stays free for
        # concurrent enqueue and status. The service deduplicates a retry if
        # this process crashes after remote commit and before marking accepted.
        try:
            result = subprocess.run(
                [binary, "turn-update", "--stdin"], input=payload, text=True,
                timeout=max(deadline - time.monotonic(), 0.01),
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
            )
        except (subprocess.TimeoutExpired, OSError):
            result = None
        if result is not None and result.returncode == 0:
            delivery = "accepted"
        elif result is not None and result.returncode in (1, 2):
            delivery = "rejected"
            rejected = True
            print("tix rejected a turn update. Run the hook with status.", file=sys.stderr)
        else:
            print("tix turn update remains pending. Run the hook with retry.", file=sys.stderr)
            return 1
        with database:
            database.execute("UPDATE updates SET delivery = ? WHERE turn_id = ?", (delivery, turn_id))
        if delivery == "accepted" and state == "completed":
            collect_credentials(binary)
    print("tix turn updates may remain pending. Run the hook with retry.", file=sys.stderr)
    return 1


def collect_credentials(binary):
    try:
        result = subprocess.run(
            [binary, "credentials", "gc"], timeout=4, check=False, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
        )
        if result.returncode == 0:
            return
    except (OSError, subprocess.TimeoutExpired):
        pass
    print("Credential cleanup is pending. Run tix credentials gc.", file=sys.stderr)


def read_binding(path):
    parent = path.parent.stat()
    source = path.lstat()
    if parent.st_uid != os.getuid() or parent.st_mode & 0o077:
        raise ValueError("place the turn binding in a private, user-owned directory")
    if not stat.S_ISREG(source.st_mode) or source.st_uid != os.getuid() or source.st_mode & 0o022:
        raise ValueError("turn binding must be a regular, user-owned file")
    binding = json.loads(path.read_text(encoding="utf-8"))
    return {field: identifier(binding, field) for field in ("project", "ticket", "claim")}


def run(mode):
    selected = os.environ.get("TIXOLOGY_TURN_BINDING")
    if mode == "stop" and not selected:
        print("{}")
        return 0
    profile = os.environ.get("TIXOLOGY_PROFILE")
    if not selected or not profile:
        raise ValueError("set TIXOLOGY_TURN_BINDING and TIXOLOGY_PROFILE")
    path = Path(selected)
    if not path.is_absolute():
        raise ValueError("TIXOLOGY_TURN_BINDING must be an absolute path")
    if mode == "stop":
        turn = host_turn(json.load(sys.stdin))
        if turn is None:
            print("{}")
            return 0
    binding = read_binding(path)
    os.umask(0o077)
    with closing(sqlite3.connect(path.with_suffix(path.suffix + ".sqlite3"), timeout=8)) as database:
        bind_outbox(database, binding, profile)
        if mode == "status":
            database.row_factory = sqlite3.Row
            rows = database.execute("SELECT turn_id, state, delivery FROM updates ORDER BY rowid")
            print(json.dumps([dict(row) for row in rows]))
            return 0
        if mode == "stop":
            enqueue(database, binding, *turn)
        status = deliver(database, path.with_suffix(path.suffix + ".lock"))
    if mode == "stop" and status == 0:
        print("{}")
    return status


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("stop", "retry", "status"))
    options = parser.parse_args()
    try:
        sys.exit(run(options.mode))
    except (OSError, ValueError, AttributeError, sqlite3.Error) as error:
        print(f"tix turn hook: {error}", file=sys.stderr)
        sys.exit(1)
