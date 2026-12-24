#!/usr/bin/env python3
"""Tell the host how to load the current authorized tix intake context."""

if __name__ == "__main__":
    from live_release import dispatch
    dispatch(__file__)

import json
import os
from pathlib import Path
import sys
import subprocess

import assignment
from codex_release_launch import REFERENCE, note_startup

from intake import (CONTEXT, DIGEST, HOST, RESUME, WORKER, record_session, session_id,
                    brief_session_binding, read_snapshot, start_content, startup_marker, worker_content)
from turn_binding import read_binding
from path_policy_hook import initialize, receipt_path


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
    snapshot, _ = read_snapshot(Path(context))
    brief = "execution_brief" in snapshot
    if brief or not resume or (host == "codex" and env.get(WORKER) == "1"):
        path = Path(env["TIXOLOGY_TURN_BINDING"])
        binding = read_binding(path, activity=brief)
    if brief:
        message = None if host in {"claude", "opencode"} else start_content(Path(context), binding)
    elif host == "codex" and env.get(WORKER) == "1":
        message = worker_content(Path(context), binding)
    else:
        message = None if host == "claude" else start_content(Path(context))
    if not resume:
        record_session(path, host, binding, session, env[DIGEST],
                       brief_binding=brief_session_binding(snapshot, binding) if brief else None)
    startup_marker(context).touch(mode=0o600, exist_ok=True)
    if message is None:
        return {}
    if agy:
        return {"injectSteps": [{"ephemeralMessage": message}]}
    return {"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": message}}


if __name__ == "__main__":
    try:
        event = json.load(sys.stdin) if os.environ.get(REFERENCE) else None
        if sys.argv[1:] == [assignment.FLAG]:
            if not os.environ.get(assignment.ACTIVATION):
                if event is not None:
                    note_startup(event, os.environ)
                print("{}")
                sys.exit(0)
            if event is None:
                event = json.load(sys.stdin)
            activation = assignment.load(os.environ, workspace=assignment.event_workspace(event, os.environ))
        else:
            activation = None
        if event is None:
            event = json.load(sys.stdin)
        if activation:
            assignment.authorize(activation, event, os.environ, brief_startup=True)
            if activation.get("path_policy"):
                snapshot, _ = read_snapshot(Path(activation["context"]))
                session = event["conversationId" if activation["host"] == "agy" else "session_id"]
                initialize(receipt_path(Path(activation["binding_path"])), session,
                           Path(activation["workspace"]), snapshot["execution_brief"]["payload"])
        result = startup(event, os.environ)
        note_startup(event, os.environ)
        print(json.dumps(result, ensure_ascii=False))
    except (OSError, ValueError, TypeError, AttributeError, KeyError, subprocess.SubprocessError) as error:
        print(f"Tixology could not load the host's intake context: {error}.", file=sys.stderr)
        sys.exit(1)
