#!/usr/bin/env python3
"""Tell the host how to load the current authorized tix intake context."""

import json
import os
from pathlib import Path
import sys
import subprocess

import assignment

from intake import (CONTEXT, DIGEST, HOST, RESUME, WORKER, record_session, session_id,
                    start_content, startup_marker, worker_content)
from turn_binding import read_binding


def startup(event, env):
    context = env.get(CONTEXT)
    host = env.get(HOST)
    if not context or host is None:
        return {}
    agy = host == "agy"
    name = event.get("hookEventName" if agy else "hook_event_name")
    if name != "SessionStart":
        return {}
    session = event.get("conversationId" if agy else "session_id")
    if not session_id(session):
        return {}
    resume = env.get(RESUME)
    if resume and session != resume:
        return {}
    if not resume and not agy and event.get("source") != "startup":
        return {}
    if not resume or (host == "codex" and env.get(WORKER) == "1"):
        path = Path(env["TIXOLOGY_TURN_BINDING"])
        binding = read_binding(path)
    if host == "codex" and env.get(WORKER) == "1":
        message = worker_content(Path(context), binding)
    else:
        message = None if host == "claude" else start_content(Path(context))
    if not resume:
        record_session(path, host, binding, session, env[DIGEST])
    startup_marker(context).touch(mode=0o600, exist_ok=True)
    if message is None:
        return {}
    if agy:
        return {"injectSteps": [{"ephemeralMessage": message}]}
    return {"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": message}}


if __name__ == "__main__":
    try:
        if sys.argv[1:] == [assignment.FLAG]:
            activation = assignment.load(os.environ)
            if activation is None:
                print("{}")
                sys.exit(0)
        else:
            activation = None
        event = json.load(sys.stdin)
        if activation:
            assignment.authorize(activation, event, os.environ)
        print(json.dumps(startup(event, os.environ)))
    except (OSError, ValueError, TypeError, AttributeError, KeyError, subprocess.SubprocessError) as error:
        print(f"Tixology could not load the host's intake context: {error}.", file=sys.stderr)
        sys.exit(1)
