"""Pass allowlisted host observations to the opt-in local Tixology collector."""

import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time

from tix_command import recovery_deadline, recovery_options, tix_binary, workspace_directory

PREFIX = "TIXOLOGY_TRACE_"
HOST = "TIXOLOGY_TURN_TRACE_HOST"
PROJECT = "TIXOLOGY_TURN_TRACE_PROJECT"
SUPPORTED_HOSTS = ("codex", "claude")


def dropped():
    print("Tixology trace collector could not record an observation.", file=sys.stderr)


def invoke(arguments, env, payload=None, *, timeout=2):
    return subprocess.run(
        [tix_binary(), "--project", env[PROJECT], "trace", *arguments],
        cwd=workspace_directory(), encoding="utf-8",
        input=payload or "", capture_output=True, check=False,
        **recovery_options(min(recovery_deadline(), time.monotonic() + timeout), env=env),
    )


def record(kind, env=None, *, coverage=None, role=None, payload=None, timeout=2):
    env = os.environ if env is None else env
    if PROJECT not in env:
        return
    args = ["record", kind]
    host = env.get(HOST, "unknown")
    args += ["--host", host]
    if coverage:
        args += ["--coverage", coverage]
    if role:
        args += ["--role", role]
    try:
        if invoke(args, env, payload, timeout=timeout).returncode:
            dropped()
    except (OSError, ValueError, subprocess.SubprocessError):
        dropped()


def record_deliveries(observations, *, deadline):
    deadline = min(deadline, time.monotonic() + 2)
    for kind, env in observations:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            dropped()
            return
        record(kind, env, coverage="partial", timeout=remaining)


def configure(command, binding, *, attempt=None):
    env = dict(os.environ)
    parent_project = env.get(PROJECT)
    parent = env.get(PREFIX + "RUN_ID") or env.get(PREFIX + "PARENT_ID")
    for field in ("RUN_ID", "PARENT_ID", "SESSION_ID", "TURN_ID", "TICKET_ID", "CLAIM_ID"):
        env.pop(PREFIX + field, None)
    env.pop(PROJECT, None)
    env.pop(HOST, None)
    if not binding:
        return env
    project = binding["project"]
    probe_env = {**env, PROJECT: project}
    try:
        probe = invoke(["inspect"], probe_env)
        # An older CLI lacks trace entirely and keeps the launcher usable.
        if probe.returncode or json.loads(probe.stdout).get("enabled") is not True:
            return env
    except (OSError, ValueError, AttributeError, subprocess.SubprocessError):
        dropped()
        return env
    env[PROJECT] = project
    if not attempt:
        env[PREFIX + "RUN_ID"] = secrets.token_hex(16)
    env[PREFIX + "TICKET_ID"] = binding["ticket"]
    if parent_project == project and re.fullmatch(r"[a-f0-9]{32}|[a-f0-9]{64}", parent or ""):
        env[PREFIX + "PARENT_ID"] = parent
    # This is the public claim reference, not the lease bearer token.
    if re.fullmatch(r"[a-f0-9]{64}", binding["claim"]):
        env[PREFIX + "CLAIM_ID"] = binding["claim"]
    host = Path(command[0]).name
    if host in SUPPORTED_HOSTS:
        env[HOST] = host
        if attempt:
            env[PREFIX + "RUN_ID"] = attempt
        else:
            record("launch", env, coverage="partial")
    elif not attempt:
        record("gap", env, coverage="unavailable")
    return env


def event_environment(event, *, needs_turn=True):
    env = dict(os.environ)
    host = env.get(HOST)
    if host not in SUPPORTED_HOSTS or PROJECT not in env:
        return None
    fields = {"SESSION_ID": "session_id"}
    if needs_turn:
        fields["TURN_ID"] = "turn_id" if host == "codex" else "prompt_id"
    for name, field in fields.items():
        value = event.get(field)
        if not isinstance(value, str) or not value or len(value) > 128:
            return None
        env[PREFIX + name] = hashlib.sha256(f"{host}:{field}:{value}".encode()).hexdigest()
    return env


def saved_selectors(env):
    """Keep only trace routing metadata with a pending delivery."""
    keys = (PROJECT, HOST, *(PREFIX + key for key in (
        "RUN_ID", "PARENT_ID", "SESSION_ID", "TURN_ID", "TICKET_ID",
        "CLAIM_ID", "REVISION", "PHASE",
    )))
    return {key: env[key] for key in keys if key in env}


def delivery_environment(selectors):
    current = {key: value for key, value in os.environ.items()
               if not key.startswith(PREFIX) and key not in (PROJECT, HOST)}
    return {**current, **selectors}
