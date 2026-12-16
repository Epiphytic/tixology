#!/usr/bin/env python3
"""Enforce signed path policy for the authorized Codex or Claude session."""

if __name__ == "__main__":
    from live_release import dispatch
    dispatch(__file__)

import json
import os
from pathlib import Path
import re
import subprocess
import sys

import assignment
from execution_brief import unique_object
from intake import CONTEXT, read_snapshot, record_session, session_id, session_receipt
from path_policy import (ACK, FORMAT, Ledger, ToolAccess, acknowledge, check_tool, footprint, git, is_tix_read,
                         path_candidates, restore, seed, shell_words, signed_policy, verify_handoff)
from tix_command import tix_binary
from turn_binding import read_binding

MANAGED = "TIXOLOGY_HOOK_MANAGED_POLICY"
MANAGED_LIMIT = 128 * 1024


def receipt_path(binding_path):
    return binding_path.with_suffix(".path-policy.json")


def initialize(path, session, workspace, payload):
    with Ledger(path, session, open_session=True) as ledger:
        if "base" not in ledger.data:
            ledger.data["base"] = git(workspace, "rev-parse", "--verify", "HEAD").decode().strip()
        seed(ledger, {"rules": [rule for rule in payload["rules"] if rule.get("format") == "policy-v1"]})


def check_bound_handoff(path, env, *, head=None, revision=None):
    if not env.get(CONTEXT):
        return
    snapshot, _ = read_snapshot(Path(env[CONTEXT]))
    policy = snapshot.get("execution_brief", {}).get("payload", {}).get("policy", {})
    if policy.get("path_check") != FORMAT:
        return
    if revision is not None and revision != snapshot["revision"]:
        raise ValueError("handoff revision differs from the authorized path policy")
    binding = read_binding(path, activity=True)
    session = assignment.private_json(session_receipt(path))["session"]
    if activation := env.get(assignment.ACTIVATION):
        session = assignment.private_json(assignment.session_pin(Path(activation)))["session"]
    resolve = signed_policy(binding, snapshot["revision"], env, include_declared_revision_paths=True)
    with Ledger(receipt_path(path), session) as ledger:
        verify_handoff(ledger, Path.cwd().resolve(), resolve, head)


def ordinary(env, event):
    activation = assignment.load(env)
    if not activation or activation.get("path_policy") is not True:
        return None
    source = event.get("source") if event.get("hook_event_name") == "SessionStart" else None
    session, _ = assignment.validate_local(activation, event, env, policy_reset=source == "clear")
    path = Path(activation["binding_path"])
    resolver = lambda declared=False: signed_policy(
        activation["binding"], activation["revision"], env, include_declared_revision_paths=declared)
    return session, receipt_path(path), Path(activation["workspace"]), resolver, activation


def managed(env, event):
    path = Path(env[MANAGED])
    activation = assignment.private_json(path, limit=MANAGED_LIMIT)
    root = Path(activation["workspace"])
    session = event.get("session_id")
    if (Path.cwd().resolve() != root or Path(event.get("cwd", root)).resolve() != root
            or not session_id(session)
            or not assignment.under_host(activation["pid"], activation["process_start"])):
        raise ValueError("workflow path hook does not belong to this lease")
    binding = activation["binding"]
    resolver = lambda declared=False: signed_policy(binding, activation["revision"], env,
        event_id=activation["event_id"], include_declared_revision_paths=declared)
    return session, receipt_path(path), root, resolver, None


def replace_session_pin(activation, session, env):
    pin = assignment.session_pin(Path(env[assignment.ACTIVATION]))
    if assignment.private_json(pin)["session"] != session:
        # The ledger lock also serializes duplicate clear events.
        replacement = pin.with_name(f"{pin.name}.{os.getpid()}")
        try:
            assignment.pin_session(replacement, session)
            os.replace(replacement, pin)
        finally:
            replacement.unlink(missing_ok=True)
    record_session(Path(activation["binding_path"]), activation["host"], activation["binding"], session,
                   activation["intake_snapshot"], brief_binding={
                       "generation": activation["binding"]["generation"], "revision": activation["revision"],
                   })


def handle(event, env):
    managed_role = MANAGED in env
    name, source = event.get("hook_event_name"), event.get("source")
    if name == "SessionStart" and source == "startup" and not managed_role:
        return {}
    scope = managed(env, event) if managed_role else ordinary(env, event)
    if scope is None:
        return {}
    session, path, workspace, resolve, activation = scope
    if name == "SessionStart" and source == "startup" and managed_role:
        document = assignment.private_json(Path(env[MANAGED]), limit=MANAGED_LIMIT)
        # Receipt initialization must precede the first role tool, including a
        # role that was handed a brief on stdin.
        initialize(path, session, workspace, document["payload"])
        return {}
    reset = name == "SessionStart" and source in {"compact", "clear"}
    if not path.is_file():
        raise ValueError("verified path policy startup has not established a session")
    with Ledger(path, session, clear=reset and source == "clear") as ledger:
        if reset:
            # Codex/Claude do not supply a reset ID. Their transcript length
            # distinguishes later compactions without reading transcript content.
            transcript = event.get("transcript_path")
            stamp = Path(transcript).stat() if isinstance(transcript, str) and Path(transcript).is_file() else None
            key = [source, session, event.get("turn_id"),
                   [stamp.st_ino, stamp.st_size, stamp.st_mtime_ns] if stamp else None]
            result = restore(ledger, key, resolve(True), expected_paths=())
            if activation and source == "clear":
                replace_session_pin(activation, session, env)
            return result
        if name != "PreToolUse":
            return {}
        arguments = event.get("tool_input")
        command = arguments.get("command", arguments.get("cmd")) if isinstance(arguments, dict) else None
        if event.get("tool_name") in {"Bash", "exec_command", "shell_command"} and isinstance(command, str):
            if ACK.fullmatch(command):
                if not resolve()("read", frozenset(), False)["ready"]:
                    raise ValueError("signed path policy is not ready")
                return acknowledge(ledger, command)
            words = shell_words(command)
            binary = tix_binary(env)
            if is_tix_read(words, binary):
                # These explicit reads use the CLI's own signer and server
                # authorization. They do not read a repository file.
                return {}
            if words and words[0] in {"tix", binary} and not arguments.get("workdir"):
                special = signed_tool(words, ledger, workspace, resolve)
                if special is not None:
                    return special
            helper = 'python3 "$TIXOLOGY_TURN_HOOK" '
            if activation and command.startswith(helper):
                options = shell_words(command.removeprefix(helper))
                if options and options[0] in {"prepare-review-handoff", "prepare-completion", "prepare-hold-handoff"}:
                    # The bound helper independently checks its exact artifact
                    # and policy before it creates a handoff or completion.
                    return {}
        access = footprint(event, workspace)
        return check_tool(ledger, access, event.get("tool_use_id"), resolve()) if access else {}


def signed_tool(words, ledger, workspace, resolve):
    if len(words) == 3 and words[1] == "complete":
        verify_handoff(ledger, workspace, resolve(True))
        return {}
    if len(words) != 6 or words[1:3] != ["request", "POST"] or words[4] != "--json":
        return None
    route, body_path = words[3], words[5]
    match = re.fullmatch(r"/tasks/[^/]+/(policy/check|workflow/attempts/\d+/submit|detached-review/submit)",
                         route)
    if not match or body_path == "-":
        return None
    paths, uncertain = path_candidates(workspace, workspace, [body_path])
    if reason := check_tool(ledger, ToolAccess("read", paths, uncertain), None, resolve()):
        return reason
    if match[1] == "policy/check":
        return {}
    body = Path(body_path)
    if uncertain or not body.resolve().is_relative_to(workspace):
        raise ValueError("handoff JSON needs an exact local file")
    with body.open("rb") as stream:
        raw = stream.read(96 * 1024 + 1)
    if len(raw) > 96 * 1024:
        raise ValueError("handoff JSON exceeds request size")
    request = json.loads(raw, object_pairs_hook=unique_object)
    if match[1].startswith("workflow/"):
        artifact = request["artifact"]
        verify_handoff(ledger, workspace, resolve(True), artifact["head"], artifact["base"])
    else:
        verify_handoff(ledger, workspace, resolve(True), request["artifact_head"])
    return {}


if __name__ == "__main__":
    try:
        if not os.environ.get(assignment.ACTIVATION) and MANAGED not in os.environ:
            print("{}")
        else:
            raw = sys.stdin.buffer.read(2 * 1024 * 1024 + 1)
            if len(raw) > 2 * 1024 * 1024:
                raise ValueError("path policy event exceeds its limit")
            print(json.dumps(handle(json.loads(raw, object_pairs_hook=unique_object), os.environ)))
    except (OSError, ValueError, TypeError, AttributeError, KeyError, subprocess.SubprocessError):
        # Exit 2 blocks a supported tool in both hosts. Keep signed errors and
        # hook input out of transcripts when authority cannot be verified.
        print("Tixology could not verify the assigned path policy. Check the claim and signed policy before retrying.",
              file=sys.stderr)
        sys.exit(2)
