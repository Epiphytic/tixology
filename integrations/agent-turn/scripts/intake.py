"""Load authorized tix context and bind a host conversation to its lease."""

import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from turn_binding import read_binding


HOSTS = {"codex", "claude", "agy"}
CONTEXT = "TIXOLOGY_CLAIM_CONTEXT"
HOST = "TIXOLOGY_INTAKE_HOST"
RESUME = "TIXOLOGY_INTAKE_RESUME"
GROUPS = ("project_ontologies", "specifications", "rules", "decisions")


def read_result(command, env=None, timeout=30):
    response = subprocess.run(
        command, env=env, timeout=timeout, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, text=True, check=True,
    )
    return json.loads(response.stdout)


def read_context(binary, binding, env, *, view, revision=None):
    ticket = binding["ticket"]
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", ticket):
        raise ValueError("invalid ticket ID in intake binding")
    base = f"/tasks/{ticket}/{view}"
    route = base
    snapshot = None
    seen = set()
    groups = GROUPS if view == "intake" else ("rules",)
    while True:
        try:
            page = read_result([binary, "request", "GET", route], env=env)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            raise ValueError(f"signed {view} read failed; no agent host was started") from error
        if not isinstance(page, dict) or page.get("project") != binding["project"]:
            raise ValueError(f"{view} response does not match the bound project")
        if view == "intake" and (page.get("ticket") != ticket or page.get("claim_id") != binding["claim"]):
            raise ValueError("intake response does not match the bound lease")
        if revision is None:
            revision = page.get("revision")
        if type(revision) is not int or revision <= 0 or page.get("revision") != revision:
            raise ValueError(f"{view} response does not match the bound revision")
        if snapshot is None:
            snapshot = {"revision": revision, **{group: [] for group in groups}}
        for group in groups:
            items = page.get(group)
            if not isinstance(items, list):
                raise ValueError(f"{view} response is missing {group}")
            snapshot[group].extend(items)
        cursor = page.get("next_cursor", "")
        if cursor is None:
            return snapshot
        if not isinstance(cursor, str) or not re.fullmatch(r"[0-9]+\.[a-f0-9]{64}", cursor) or cursor in seen:
            raise ValueError(f"{view} response returned an invalid or repeated cursor")
        seen.add(cursor)
        route = f"{base}?cursor={cursor}"


def session_receipt(binding_path):
    return binding_path.with_suffix(binding_path.suffix + ".session.json")


def session_id(value):
    return isinstance(value, str) and re.fullmatch(
        r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", value,
    )


def resume_target(command):
    host = Path(command[0]).name
    explicit = []
    for index, raw in enumerate(command[1:], start=1):
        if raw == "--":
            break
        option, equals, value = raw.partition("=")
        next_value = command[index + 1] if index + 1 < len(command) else None
        if host == "codex":
            if option == "resume":
                explicit.append(next_value)
            elif option in ("fork", "--last", "--all"):
                raise ValueError("use an exact recorded Codex session ID for tix resume")
        elif host == "claude":
            if option in ("-r", "--resume"):
                explicit.append(value if equals else next_value)
            elif option in ("-c", "--continue", "--fork-session", "--session-id",
                            "--from-pr", "--teleport", "--cloud", "--remote"):
                raise ValueError("use an exact recorded Claude Code session ID for tix resume")
        elif host == "agy":
            if option in ("-r", "--resume", "--conversation"):
                explicit.append(value if equals else next_value)
            elif option in ("-c", "--continue", "--remote-agent", "--remote-control"):
                raise ValueError("use an exact recorded Antigravity conversation ID for tix resume")
    if not explicit:
        return None
    if len(explicit) != 1 or not session_id(explicit[0]):
        raise ValueError("use one exact recorded session ID for tix resume")
    return explicit[0]


def launch_environment(command, path, *, managed, env=None):
    host = Path(command[0]).name
    resume = resume_target(command)
    if managed and resume is not None:
        raise ValueError("a managed tix worker requires a fresh host context")
    if resume is not None:
        binding = read_binding(path)
        try:
            receipt = json.loads(session_receipt(path).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            receipt = None
        if receipt != {"host": host, "binding": binding, "session": resume}:
            raise ValueError("the requested conversation belongs to a different or unverified tix claim")
    return {**(os.environ if env is None else env), HOST: host, RESUME: resume or ""}


def record_session(path, host, binding, identifier):
    receipt = session_receipt(path)
    # Replace our own receipt atomically. Its private directory is validated
    # by read_binding before this call.
    fd, name = tempfile.mkstemp(dir=receipt.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump({"host": host, "binding": binding, "session": identifier}, stream)
        os.replace(name, receipt)
    finally:
        Path(name).unlink(missing_ok=True)
