#!/usr/bin/env python3
"""Tell the host how to load the current authorized tix intake context."""

import json
import os
from pathlib import Path
import sys

from intake import CONTEXT, DIGEST, HOST, RESUME, record_session, session_id, start_content, startup_marker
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
    if resume:
        if session != resume:
            return {}
    elif agy or event.get("source") == "startup":
        path = Path(env["TIXOLOGY_TURN_BINDING"])
        record_session(path, host, read_binding(path), session, env[DIGEST])
    else:
        return {}
    message = None if host == "claude" else start_content(Path(context))
    startup_marker(context).touch(mode=0o600, exist_ok=True)
    if message is None:
        return {}
    if agy:
        return {"injectSteps": [{"ephemeralMessage": message}]}
    return {"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": message}}


if __name__ == "__main__":
    try:
        event = json.load(sys.stdin)
        print(json.dumps(startup(event, os.environ)))
    except (OSError, ValueError, TypeError, AttributeError, KeyError):
        print("Tixology could not load the host's intake context.", file=sys.stderr)
        sys.exit(1)
