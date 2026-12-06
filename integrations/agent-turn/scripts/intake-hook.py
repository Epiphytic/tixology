#!/usr/bin/env python3
"""Tell the host how to load the current authorized tix intake context."""

import json
import os
from pathlib import Path
import sys

from intake import CONTEXT, HOST, RESUME, record_session, session_id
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
        record_session(path, host, read_binding(path), session)
    else:
        return {}
    message = (
        f"Read the private tix context file at {context!r} before working. "
        "Use the intake field for current authorized ontology and "
        "context.rules for pinned execution rules. Verify the tix status before acting."
    )
    if agy:
        return {"injectSteps": [{"userMessage": message}]}
    return {"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": message}}


if __name__ == "__main__":
    try:
        event = json.load(sys.stdin)
        print(json.dumps(startup(event, os.environ)))
    except (OSError, ValueError, TypeError, AttributeError, KeyError):
        print("Tixology could not load the host's intake context.", file=sys.stderr)
        sys.exit(1)
