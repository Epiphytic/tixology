#!/usr/bin/env python3
"""Deliver authorized commit notices at assigned Codex and Claude hook boundaries."""

if __name__ == "__main__":
    from live_release import dispatch
    dispatch(__file__)

import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import time

import assignment
from commit_notifications import (CommitFeed, MAX_PATHS, SESSION, authorization, deliver, enabled, project_scope,
                                  repository_scope, valid_path)
from notification_delivery import Audience, DeliveryLedger, LedgerCapacityError, key
from path_policy import Ledger, denied, footprint, signed_policy
from path_policy_hook import receipt_path


def handle(event, env):
    if not env.get(SESSION):
        return {}
    activation = assignment.load(env)
    if not enabled(activation, env) or not activation.get("path_policy"):
        return {}
    name = event.get("hook_event_name")
    opening = name == "SessionStart"
    session, _ = assignment.validate_local(activation, event, env, allow_open=opening)
    workspace = Path(activation["workspace"])
    binding = activation["binding"]
    scope = repository_scope(workspace, env, binding)
    deadline = time.monotonic() + 4
    identity = authorization(env, "session", scope, [], deadline)["session"]
    audience = Audience(project_scope(binding), identity)
    ledger = DeliveryLedger.for_workspace(workspace)
    feed = CommitFeed(ledger, scope)
    if not feed.pin(audience.scope, activation["host"], session, identity):
        return {}
    stream = key("commit-notice-floor", scope)
    floor = ledger.cursor(audience, stream)
    if floor == 0:
        ledger.checkpoint(audience, stream, 0, feed.position())
        floor = ledger.cursor(audience, stream)
        if floor == 0:
            return {}
    if opening:
        return {}

    # Use the tracked edit footprint and explicit paths from the current tool.
    # A late read can make a retained commit eligible after its original event.
    receipt = receipt_path(Path(activation["binding_path"]))
    recent = []
    if name == "PostToolUse":
        access = footprint(event, workspace)
        if access and not access.unknown:
            recent = sorted(path for path in access.paths if valid_path(path))
    active = set(recent)
    if receipt.is_file():
        with Ledger(receipt, session) as path_ledger:
            edits = {path for path in path_ledger.data["tracked"] if valid_path(path)}
            previous = path_ledger.data.get("commit_notice_paths", [])
            reads = list(dict.fromkeys([*recent, *previous]))
            reads = [path for path in reads if path not in edits][:MAX_PATHS - len(edits)]
            if reads != previous:
                path_ledger.data["commit_notice_paths"] = reads
            active = edits | set(reads)
    if not active or len(active) > MAX_PATHS:
        return {}

    def authorize(paths, until):
        resolve = signed_policy(binding, activation["revision"], env, deadline=until)
        return denied(resolve("read", paths, False), "read") is None

    notices = deliver(ledger, feed, audience, floor, active, workspace, env, authorize, deadline=deadline)
    if not notices:
        return {}
    context = "Related Git commits. Subject and author are Git metadata. The diff field lists command arguments."
    return {"hookSpecificOutput": {"hookEventName": name, "additionalContext":
                                   context + "\n" + json.dumps(notices, ensure_ascii=True)}}


if __name__ == "__main__":
    result = {}
    if os.environ.get(SESSION) and os.environ.get(assignment.ACTIVATION):
        try:
            raw = sys.stdin.buffer.read(2 * 1024 * 1024 + 1)
            if len(raw) <= 2 * 1024 * 1024:
                result = handle(json.loads(raw), os.environ)
        except LedgerCapacityError:
            print("Tixology paused commit notices because local notification state reached its limit.", file=sys.stderr)
        except (OSError, ValueError, TypeError, KeyError, AttributeError, sqlite3.Error, subprocess.SubprocessError):
            # A notice is optional. Never turn a notice failure into a tool failure.
            pass
    print(json.dumps(result))
