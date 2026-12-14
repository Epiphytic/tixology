"""Locate the Tixology CLI and select its explicit or workspace-bound identity."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import time

RECOVERY_BUDGET = "TIXOLOGY_RECOVERY_BUDGET_MS"
RECOVERY_MAX_MS = 15_000


def caller_budget_ms(env):
    value = env.get(RECOVERY_BUDGET, "").removeprefix("+")
    if value.isascii() and value.isdecimal():
        digits = value.lstrip("0") or "0"
        if len(digits) <= 20:
            budget = int(digits)
            if budget <= 2**64 - 1:
                return min(budget, RECOVERY_MAX_MS)
    return RECOVERY_MAX_MS


def recovery_deadline(limit_ms=RECOVERY_MAX_MS):
    return time.monotonic() + min(caller_budget_ms(os.environ), limit_ms) / 1000


def recovery_options(deadline, *, env=None):
    """Let tix settle and log its outcome before the caller stops the child."""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise subprocess.TimeoutExpired("tix", 0)
    slack = min(0.1, remaining / 10)
    budget = min(RECOVERY_MAX_MS, int((remaining - slack) * 1000))
    return {"env": {**(os.environ if env is None else env), RECOVERY_BUDGET: str(budget)},
            "timeout": remaining}


def probe_options(*, timeout=5, env=None):
    env = os.environ if env is None else env
    budget = caller_budget_ms(env)
    if budget == 0:
        # Allow one initial probe while disabling native recovery.
        return {"env": {**env, RECOVERY_BUDGET: "0"}, "timeout": timeout}
    return recovery_options(time.monotonic() + min(timeout, budget / 1000), env=env)


def tix_binary(env=None):
    env = os.environ if env is None else env
    binary = env.get("TIXOLOGY_TURN_BINARY") or shutil.which("tix", path=env.get("PATH", os.defpath))
    if not binary or not Path(binary).is_absolute():
        raise ValueError("an absolute tix binary path is required")
    return binary


def identity_selection(project=None, *, deadline=None, env=None):
    env = os.environ if env is None else env
    profile = env.get("TIXOLOGY_PROFILE")
    pointer = env.get("TIXOLOGY_IDENTITY_FILE")
    if workspace_directory(env) is not None and (profile is not None or pointer is not None):
        raise ValueError("an explicit signer conflicts with the launcher's workspace pin")
    if profile is not None:
        if not profile.strip():
            raise ValueError("TIXOLOGY_PROFILE must name a profile")
        return ["profile", profile]
    if pointer is None:
        return workspace_selection(project, deadline=deadline, env=env)
    path = Path(pointer)
    if not path.is_absolute() or not path.is_file():
        raise ValueError("TIXOLOGY_IDENTITY_FILE must name an absolute file")
    identity = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(identity, dict) or not all(
        isinstance(identity.get(key), str) and identity[key].strip() for key in ("profile", "public_key")
    ):
        raise ValueError("identity pointer requires a profile and public_key")
    # Keep the pointer in the child environment. The CLI verifies the actual key.
    return ["pointer", str(path), identity["profile"], identity["public_key"]]


def workspace_directory(env=None):
    env = os.environ if env is None else env
    directory = env.get("TIXOLOGY_TURN_WORKSPACE")
    if directory is not None and not Path(directory).is_absolute():
        raise ValueError("the pinned workspace directory must be absolute")
    return directory


def pin_workspace(selection):
    if selection[0] == "workspace" and workspace_directory() is None:
        os.environ["TIXOLOGY_TURN_WORKSPACE"] = os.getcwd()
        os.environ["TIXOLOGY_TURN_WORKSPACE_PIN"] = json.dumps(selection)


def workspace_selection(project, *, deadline=None, env=None):
    # Let the CLI resolve Git metadata and enforce the binding's fail-closed rules.
    env = dict(os.environ if env is None else env)
    directory = workspace_directory(env)
    if deadline is None:
        # This local check is needed to persist an outbox row even when no
        # remote recovery budget remains.
        env.pop(RECOVERY_BUDGET, None)
        options = {"timeout": 2, "env": env}
    else:
        options = recovery_options(min(deadline, time.monotonic() + 2), env=env)
    probe = subprocess.run(
        [tix_binary(env), "credentials", "workspace"], cwd=directory,
        stdin=subprocess.DEVNULL, capture_output=True, text=True, **options,
    )
    if probe.returncode:
        raise ValueError(
            "could not select a bound Tixology workspace; run tix credentials workspace for details"
        )
    workspace = json.loads(probe.stdout)
    fields = ("origin", "project", "profile", "public_key")
    if not isinstance(workspace, dict) or not all(
        isinstance(workspace.get(field), str) and workspace[field].strip() for field in fields
    ):
        raise ValueError("invalid Tixology worktree identity")
    if project is not None and project != workspace["project"]:
        raise ValueError("the claim and worktree belong to different projects")
    selection = ["workspace", *(workspace[field] for field in fields)]
    if directory is not None and env.get("TIXOLOGY_TURN_WORKSPACE_PIN") != json.dumps(selection):
        raise ValueError("the workspace identity changed after launch")
    return selection
