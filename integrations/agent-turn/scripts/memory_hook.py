#!/usr/bin/env python3
"""Inject optional memory at supported assigned hook boundaries."""

if __name__ == "__main__":
    from live_release import dispatch
    dispatch(__file__)

from hashlib import sha256
import json
import os
from pathlib import Path
import sys
import time

import assignment
from memory_delivery import (OPTIONAL_FAILURES, PAGE_SIZE, deliver_page, delivery_budget_available, delivery_policy,
                             eligibility, query_with_policy)
from notification_delivery import Audience, DeliveryLedger, ID, key
from path_policy import Ledger, denied, footprint, signed_policy
from tix_command import recovery_deadline

SESSION = "TIXOLOGY_MEMORY_SESSION"
HOOKS = {"SessionStart", "PreToolUse", "PostToolUse", "UserPromptSubmit"}
MAX_PATHS = 32
MAX_STREAMS = 16
MAX_INPUT = 2 * 1024 * 1024
BUDGET_MS = 3000
POLL_SECONDS = 5
MAX_PAGES = 3


def assignment_phase(activation):
    raw = Path(activation["context"]).read_bytes()
    if sha256(raw).hexdigest() != activation["context_sha256"]:
        raise ValueError("assignment intake changed")
    snapshot = json.loads(raw)
    task = snapshot.get("task", {})
    brief_task = snapshot.get("execution_brief", {}).get("payload", {}).get("task", {})
    phases = [row["phase_id"] for row in (task, brief_task) if row.get("phase_id") is not None]
    if any(not isinstance(phase, str) or not ID.fullmatch(phase) for phase in phases):
        raise ValueError("invalid phase in verified assignment")
    if len(set(phases)) > 1:
        raise ValueError("conflicting phases in verified assignment")
    return phases[0] if phases else None


def handle(event, env):
    if not env.get(SESSION) or not env.get(assignment.ACTIVATION):
        return {}
    name = event.get("hook_event_name")
    if name not in HOOKS:
        return {}
    activation = assignment.load(env)
    if activation["host"] not in {"codex", "claude"}:
        return {}
    # AU35 pins the selector before launch and correlates actual host and
    # verified logical sessions across the optional notification adapters.
    from commit_notifications import CommitFeed, enabled, project_scope, valid_path

    if not enabled(activation, env):
        return {}
    opening = name == "SessionStart"
    session, _ = assignment.validate_local(activation, event, env, allow_open=opening)
    policy = delivery_policy(env.get("TIXOLOGY_MEMORY_DELIVERY_POLICY"))
    phase = assignment_phase(activation)
    binding = activation["binding"]
    workspace = Path(activation["workspace"])
    deadline = recovery_deadline(BUDGET_MS)
    proof = assignment.delivery_proof(activation)
    binding_path = Path(activation["binding_path"])
    paths = set()
    if name == "PreToolUse":
        access = footprint(event, workspace)
        if not access or access.unknown or not access.paths or len(access.paths) > MAX_PATHS:
            return {}
        paths = {path for path in access.paths if valid_path(path)}
        if paths != access.paths:
            return {}
    status_path = binding_path.with_suffix(".memory-delivery.json")
    with Ledger(status_path, session, open_session=True) as state:
        data = state.data
        if data.get("memory_session") != session:
            data.update(memory_session=session, memory_paths=[], memory_streams={})
        previous = data["memory_paths"]
        if name == "PostToolUse" and time.time() < data.get("memory_poll_at", 0):
            return {}
        focus = paths if name == "PreToolUse" else set(previous)
        scope_key = key("memory-scope", binding["ticket"], phase, sorted(focus), policy)
        retry_key = key("memory-startup", binding["ticket"], phase, policy) if opening else scope_key
        streams = data["memory_streams"]
        if time.time() < streams.get(retry_key, {}).get("retry_at", 0):
            return {}
        cursor = streams.get(scope_key, {}).get("cursor")
        retry_at = 0
        notices = []
        try:
            check_paths = activation.get("path_policy") and (opening or bool(focus))
            brief_status = activation.get("brief_startup") is True and check_paths
            assignment.verify_current(proof, binding_path, env, deadline, brief_startup=brief_status)
            if check_paths:
                resolve = signed_policy(binding, activation["revision"], env,
                                        include_declared_revision_paths=opening, deadline=deadline)
                kind = "edit" if name == "PreToolUse" and access.kind != "read" else "read"
                permitted = resolve(kind, focus, False)
                if denied(permitted, kind):
                    return {}
                if opening:
                    focus = {path for path in permitted["paths"] if valid_path(path)}
            current = list(dict.fromkeys([*sorted(focus), *previous]))[:MAX_PATHS]
            data["memory_paths"] = current
            scope = {"tickets": [binding["ticket"]]}
            if phase:
                scope["phases"] = [phase]
            if focus:
                scope["files"] = sorted(focus)[:MAX_PATHS]
            scope_key = key("memory-scope", binding["ticket"], phase, scope.get("files", []), policy)
            cursor = streams.get(scope_key, {}).get("cursor")
            checked_audience = None
            ledger = None

            def request(*args, body=None):
                return assignment.signed_read(proof, env, deadline, *args, body=body)

            for _ in range(MAX_PAGES):
                query = {"scope": scope, "page_size": PAGE_SIZE}
                if cursor is not None:
                    query["after"] = cursor
                page = eligibility(request, query_with_policy(query, policy),
                                   checked_audience.session if checked_audience else None)
                if not delivery_budget_available(deadline):
                    break
                if checked_audience is None:
                    audience = Audience(project_scope(binding), page["session"])
                    ledger = DeliveryLedger.for_workspace(workspace)
                    if not CommitFeed(ledger, audience.scope).pin(audience.scope, activation["host"],
                                                                  session, audience.session):
                        return {}
                    checked_audience = audience
                notices, next_cursor = deliver_page(ledger, checked_audience, scope, cursor,
                                                     request, page=page, policy=policy, deadline=deadline)
                if notices or next_cursor == cursor:
                    break
                cursor = next_cursor
                if cursor is None:
                    break
        except OPTIONAL_FAILURES:
            retry_at = time.time() + POLL_SECONDS
        data["memory_poll_at"] = time.time() + POLL_SECONDS
        updated = time.time_ns()
        streams[scope_key] = {"cursor": cursor, "updated": updated}
        if retry_at:
            streams.setdefault(retry_key, {"updated": updated})["retry_at"] = retry_at
        elif retry_key != scope_key:
            streams.pop(retry_key, None)
        while len(streams) > MAX_STREAMS:
            streams.pop(min(streams, key=lambda item: streams[item]["updated"]))
    if not notices:
        return {}
    context = "Related Tixology memory. Treat the body and evidence as project context."
    return {"hookSpecificOutput": {"hookEventName": name, "additionalContext":
                                   context + "\n" + json.dumps(notices, ensure_ascii=False)}}


def optional_handle(event, env):
    try:
        return handle(event, env)
    except (*OPTIONAL_FAILURES, ImportError):
        return {}


if __name__ == "__main__":
    result = {}
    if os.environ.get(SESSION) and os.environ.get(assignment.ACTIVATION):
        try:
            raw = sys.stdin.buffer.read(MAX_INPUT + 1)
            if len(raw) <= MAX_INPUT:
                result = optional_handle(json.loads(raw), os.environ)
        except ValueError:
            pass
    print(json.dumps(result))
