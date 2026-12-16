#!/usr/bin/env python3
"""Record the host's user submission and explicit context coverage."""

if __name__ == "__main__":
    from live_release import dispatch
    dispatch(__file__)

from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import sys
import subprocess

import assignment

from trace_context import HOST, PREFIX, PROJECT, SUPPORTED_HOSTS, dropped, event_environment, record
from turn_binding import read_binding


def new_turn(env, path):
    # Claude can repeat UserPromptSubmit on the same prompt ID for internal
    # notifications, including child results. Save only pseudonymous IDs.
    os.umask(0o077)
    with closing(sqlite3.connect(path.with_suffix(path.suffix + ".trace.sqlite3"), timeout=1)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS prompt_turns (session TEXT, turn TEXT, PRIMARY KEY(session, turn))")
        result = db.execute("INSERT OR IGNORE INTO prompt_turns VALUES (?, ?)",
                            (env[PREFIX + "SESSION_ID"], env[PREFIX + "TURN_ID"]))
        return result.rowcount == 1


def observe(activation=None):
    tracing = PROJECT in os.environ and os.environ.get(HOST) in SUPPORTED_HOSTS
    brief = activation is not None and activation.get("brief_startup") is True
    if not tracing and not brief:
        return
    raw = sys.stdin.buffer.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        if activation:
            raise ValueError("assigned trace event exceeds size limit")
        record("gap", coverage="unavailable")
        return
    event = json.loads(raw)
    name = event.get("hook_event_name")
    if brief and name == "SessionStart":
        # The intake hook authorizes and records this opening after validation.
        return
    if activation:
        assignment.authorize(activation, event, os.environ, brief_prompt=name == "UserPromptSubmit")
    if not tracing:
        return
    path = Path(os.environ["TIXOLOGY_TURN_BINDING"])
    binding = read_binding(path)
    if (binding["project"] != os.environ[PROJECT]
            or binding["ticket"] != os.environ.get(PREFIX + "TICKET_ID")):
        dropped()
        return
    if name == "UserPromptSubmit":
        env = event_environment(event)
        if env is None:
            record("gap", coverage="unavailable")
            return
        prompt = event.get("prompt")
        if new_turn(env, path) and isinstance(prompt, str) and prompt:
            record("prompt", env, role="user", coverage="partial", payload=prompt)
        record("gap", env, coverage="unavailable")
    elif activation is None and name == "SessionStart" and event.get("source") == "resume":
        env = event_environment(event, needs_turn=False)
        if env:
            record("resume", env, coverage="partial")
        else:
            record("gap", coverage="unavailable")
    elif name == "SubagentStart":
        # Hooks expose the lifecycle, but do not supply the assembled child request.
        env = event_environment(event) or event_environment(event, needs_turn=False)
        record("gap", env, coverage="unavailable")


if __name__ == "__main__":
    registered = sys.argv[1:] == [assignment.FLAG]
    activation = None
    try:
        activation = assignment.load(os.environ) if registered else None
        if activation is not None or not registered:
            observe(activation)
    except (OSError, ValueError, AttributeError, KeyError, sqlite3.Error, subprocess.SubprocessError) as error:
        if registered:
            print(f"Tixology rejected the assigned trace hook: {error}.", file=sys.stderr)
            # A failed brief startup must block a model request without the assignment.
            sys.exit(2 if activation and activation.get("brief_startup") else 1)
        dropped()
    print("{}")
