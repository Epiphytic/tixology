"""Native model sessions. Credentials remain under the provider CLI's control."""

import json
import os
import pwd
import re
import subprocess
import tempfile


def claude_turn(model, prompt):
    if model != "opus" and not re.fullmatch(r"claude-opus-[0-9]+(?:-[0-9]+)*", model):
        raise ValueError("missing_model")
    with tempfile.TemporaryDirectory() as cwd:
        env = dict(PATH=os.environ["PATH"], HOME=os.environ["HOME"],
                   USER=pwd.getpwuid(os.getuid()).pw_name)

        def invoke(args, data, reason):
            try:
                process = subprocess.run(["claude", *args], input=data, env=env, cwd=cwd,
                                         capture_output=True, timeout=90)
                if process.returncode == 0:
                    payload = json.loads(process.stdout)
                    if isinstance(payload, dict):
                        return payload
            except (OSError, ValueError, subprocess.SubprocessError):
                pass
            raise ValueError(reason)

        status = invoke(["auth", "status", "--json"], b"", "login_required")
        if (status.get("loggedIn") is not True or status.get("authMethod") != "claude.ai"
                or status.get("apiProvider") != "firstParty"):
            raise ValueError("login_required")
        turn = invoke(["--safe-mode", "--restricted", "--no-session-persistence",
                       "--strict-mcp-config", "--tools", "", "--model", model,
                       "--output-format", "json", "-p"], prompt, "turn_failed")
    usage = turn.get("modelUsage")
    answer = turn.get("result")
    if (turn.get("is_error") is not False or not isinstance(answer, str)
            or not isinstance(usage, dict) or len(usage) != 1):
        raise ValueError("unexpected_response")
    actual = next(iter(usage))
    if not re.fullmatch(r"claude-opus-[0-9]+(?:-[0-9]+)*", actual) or model not in ("opus", actual):
        raise ValueError("unexpected_model")
    return answer.strip().encode()


ORCHESTRATOR = "gemini-pro-orchestrator-neon"


def neon_ready(model):
    """Only a fixed readiness probe. The result cannot attest the served model."""
    if model != ORCHESTRATOR and not re.fullmatch(r"gemini-4-neon-(low|medium|high|xhigh)", model):
        raise ValueError("missing_model")
    account = pwd.getpwuid(os.getuid())
    if os.environ.get("HOME") != account.pw_dir:
        raise ValueError("native_probe_failed")
    with tempfile.TemporaryDirectory() as cwd:
        try:
            process = subprocess.run(
                ["agy", "--no-server", "--sandbox", "--mode", "plan",
                 "--settings", json.dumps(dict(modelProvider="", useG1Credits=False, agentMode="")),
                 "--model", model, "--output-format", "json", "--print-timeout", "45s",
                 "-p", "No tools. Reply with exactly READY."],
                env=dict(PATH=os.environ["PATH"], USER=account.pw_name, HOME=account.pw_dir),
                cwd=cwd, timeout=60, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            payload = json.loads(process.stdout) if process.returncode == 0 else None
            if (isinstance(payload, dict) and payload.get("status") == "SUCCESS"
                    and type(payload.get("num_turns")) is int and payload["num_turns"] == 1
                    and isinstance(payload.get("response"), str)
                    and payload["response"].strip() == "READY"):
                return
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
    raise ValueError("native_probe_failed")


def orchestrator_turn(model, prompt):
    """Run one local proposal. Never put source in the process arguments."""
    if model != ORCHESTRATOR:
        raise ValueError("missing_model")
    account = pwd.getpwuid(os.getuid())
    if os.environ.get("HOME") != account.pw_dir:
        raise ValueError("turn_failed")
    with tempfile.TemporaryDirectory() as cwd:
        try:
            message = dict(event="user", message=dict(content=prompt.decode()))
            process = subprocess.run(
                ["agy", "--no-server", "--sandbox", "--disable-slash-commands", "--mode", "auto",
                 "--settings", json.dumps(dict(modelProvider="", useG1Credits=False, agentMode="")),
                 "--model", model, "--input-format", "stream-json", "--output-format", "stream-json",
                 "--print-timeout", "120s", "-p", ""],
                env=dict(PATH=os.environ["PATH"], USER=account.pw_name, HOME=account.pw_dir),
                input=json.dumps(message).encode()+b"\n", cwd=cwd, timeout=135, check=True,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            return proposal_response(process.stdout)
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
    raise ValueError("turn_failed")


def proposal_response(raw):
    """Accept the user and response steps observed in agy 1.6.4."""
    events = [json.loads(line) for line in raw.splitlines()]
    if (len(events) < 4 or not all(isinstance(e, dict) for e in events)
            or events[0].get("event") != "init" or events[-1].get("event") != "result"):
        raise ValueError("turn_failed")
    for index, event in enumerate(events[1:-1]):
        step = event.get("step_update")
        expected = "user_input" if index == 0 else "agent_response"
        if (event.get("event") != "step_update" or not isinstance(step, dict)
                or step.get("step_type") != expected or step.get("state") not in ("ACTIVE", "DONE")):
            raise ValueError("turn_failed")
    payload = events[-1].get("result")
    if (events[1]["step_update"]["state"] != "DONE" or events[-2]["step_update"]["state"] != "DONE"
            or not isinstance(payload, dict) or payload.get("status") != "SUCCESS"
            or type(payload.get("num_turns")) is not int or payload["num_turns"] != 1
            or payload.get("finished_reason") or payload.get("denied_actions")
            or not isinstance(payload.get("response"), str)):
        raise ValueError("turn_failed")
    answer = payload["response"].strip().encode()
    if not 0 < len(answer) <= 65536:
        raise ValueError("turn_failed")
    return answer
