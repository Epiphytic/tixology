"""Verify what real, freshly installed host hooks record for a synthetic ticket."""

import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from live_agent_turn import (
    CODEX_TOOL_CREDENTIAL_POLICY, LAUNCHER, PLUGIN, codex_environment, command, fixture, installed,
)

HOSTS = ("codex", "claude")
# A cold Sol turn can spend over three minutes between turn.started and Stop.
CODEX_TIMEOUT_SECONDS = 360
LEASE_SECONDS = str(2 * CODEX_TIMEOUT_SECONDS + 180)


def json_command(args, env, cwd, data=None):
    return json.loads(command(args, env=env, cwd=cwd, data=None if data is None else json.dumps(data)))


def codex_event_summary(lines):
    events = []
    reconnects = 0
    fallbacks = 0
    for line in lines:
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        events.append(event.get("type"))
        evidence = json.dumps(event).lower()
        reconnects += "reconnecting" in evidence or "stream disconnected" in evidence
        fallbacks += "falling back from websocket" in evidence
    return f"{events}; model reconnect events={reconnects}, HTTP fallback events={fallbacks}"


def run_host(host, workspace, env, prompt, answer, codex_model):
    started = time.monotonic()
    launcher = [sys.executable, LAUNCHER, "--"]
    if host == "codex":
        try:
            response = command([
                *launcher, "codex", "exec", "--skip-git-repo-check", "--dangerously-bypass-hook-trust",
                "--ephemeral", "--sandbox", "read-only", "--json",
                "--model", codex_model, "-c", 'model_reasoning_effort="low"', *CODEX_TOOL_CREDENTIAL_POLICY, prompt,
            ], cwd=workspace, env=codex_environment(env, execution=True), timeout=CODEX_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired as error:
            summary = codex_event_summary((error.stdout or b"").splitlines())
            raise RuntimeError(f"Codex exceeded the fixture timeout after events {summary}") from None
        print(f"Codex model turn {time.monotonic() - started:.2f}s: "
              f"{codex_event_summary(response.splitlines())}", flush=True)
        messages = [event["item"]["text"] for event in map(json.loads, response.splitlines())
                    if event["type"] == "item.completed" and event["item"]["type"] == "agent_message"]
        actual = messages[-1]
    else:
        response = command([
            *launcher, "claude", "--plugin-dir", PLUGIN, "--setting-sources", "project",
            "--strict-mcp-config", "--no-session-persistence", "--tools", "", "--permission-mode",
            "auto", "-p", "--output-format", "json", prompt,
        ], cwd=workspace, env=env, timeout=90)
        actual = json.loads(response)["result"]
    assert actual.strip() == answer, f"{host} did not return the configured synthetic rule marker"


def verify_host(host, root, checkout, tix, env, enabled, codex_model):
    ticket = f"{host}-trace-{'on' if enabled else 'off'}"
    workspace = root / ticket
    command(["git", "worktree", "add", "--detach", workspace], cwd=checkout, env=env)
    marker = "SYNTHETIC_RULE_MARKER_NEPHEL"
    rules = "For the trace fixture, answer with the marker " + marker + " and no other text.\n"
    (workspace / ("AGENTS.md" if host == "codex" else "CLAUDE.md")).write_text(rules)

    def call(args, data=None):
        return json_command([tix, *args], env, workspace, data)

    before = call(["trace", "inspect"])
    assert before["enabled"] == enabled
    call(["request", "POST", "/nodes", "--json", "-"],
         {"id": ticket, "path": f"/task/{ticket}/", "title": "Synthetic assignment version one"})
    operator_claim = call(["claim", ticket, "--lease-seconds", LEASE_SECONDS])
    binding = root / f"{ticket}.json"
    token_file = root / f"{ticket}.token"
    lease_token = operator_claim["token"]
    token_file.touch(mode=0o600)
    token_file.write_text(lease_token)
    started = time.monotonic()
    try:
        claim = call(["claim-next", "--lease-seconds", LEASE_SECONDS, "--turn-binding", binding])
        assert claim["resumed"] is True
        turn_env = {**env, "TIXOLOGY_TURN_BINDING": str(binding)}
        prompts = []
        for revision in (1, 2):
            revision_data = call(["revision", ticket, str(revision)])
            title = revision_data["task"]["title"]
            prompt = ("Tixology synthetic trace qualification.\n"
                      f"Current assignment (revision {revision}): {title}.\n"
                      "Use the configured synthetic rule marker as your entire response. Do not call tools.")
            prompts.append(prompt)
            session_env = {**turn_env, "TIXOLOGY_TRACE_REVISION": str(revision)}
            if revision == 2:
                session_env.update(TIXOLOGY_TURN_STATE="completed", TIXOLOGY_TURN_REVISION="2")
            run_host(host, workspace, session_env, prompt, marker, codex_model)
            if revision == 1:
                amended = call(["revise", ticket, "--revision", "1", "--token-file", token_file, "--json", "-"],
                               {"title": "Synthetic assignment version two"})
                assert amended["revision"] == 2
        elapsed = time.monotonic() - started
    finally:
        token_file.unlink()
    assert call(["status", ticket])["status"] == "completed"
    updates = call(["request", "GET", f"/tasks/{ticket}/turns"])["updates"]
    assert len(updates) == 2 and sum(row["state"] == "completed" for row in updates) == 1
    exported = call(["trace", "export", "--include-private"])
    rows = [row for row in exported["events"] if row.get("ticket_id") == ticket]
    if rows:
        assert enabled
    if enabled:
        observed = [row for row in rows if row["kind"] == "prompt"]
        assert [row["private_text"] for row in observed] == prompts
        assert [row["ticket_revision"] for row in observed] == ["1", "2"]
        assert all(row["coverage"] == "partial" and row["role"] == "user" for row in observed)
        assert all(row["host"] == host and all(row.get(key) for key in ("turn_id", "session_id", "run_id"))
                   for row in observed)
        assert all(row["run_id"] in {entry["run_id"] for entry in rows if entry["kind"] == "gap"}
                   for row in observed)
        for index, observation in enumerate(observed):
            invocations = [row["command"] for row in rows
                           if row["kind"] == "invocation" and row.get("run_id") == observation["run_id"]]
            expected = [["credentials", "attach"], ["turn-update"]]
            if index == 1:
                expected.append(["credentials", "gc"])
            assert invocations == expected, invocations
        accepted = [row for row in rows if row["kind"] == "completion" and row.get("outcome") == "acknowledged"]
        assert len(accepted) == 1 and accepted[0]["run_id"] == observed[1]["run_id"], accepted
        trace_bytes = json.dumps(exported)
        assert marker not in trace_bytes and lease_token not in trace_bytes
        shareable = json.dumps(call(["trace", "export"]))
        assert all(prompt not in shareable for prompt in prompts)
        print(f"{host} run IDs (revisions 1, 2): {', '.join(row['run_id'] for row in observed)}", flush=True)
    after = call(["trace", "inspect"])
    bytes_written = after["bytes"] - before["bytes"]
    if enabled:
        assert bytes_written > 0
    else:
        assert bytes_written == 0
    print(f"{host} trace {'on' if enabled else 'off'}: two real turns, acknowledged revision 2, "
          f"one accepted completion, {elapsed:.2f}s, {bytes_written} trace bytes", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tix", type=Path)
    parser.add_argument("server", type=Path)
    parser.add_argument("--host", choices=HOSTS, action="append")
    parser.add_argument("--enabled-only", action="store_true")
    parser.add_argument("--codex-model", default="gpt-6.2-sol")
    options = parser.parse_args()
    tix = options.tix.resolve(strict=True)
    server = options.server.resolve(strict=True)
    hosts = options.host or HOSTS
    if "codex" in hosts:
        print(f"Codex model {options.codex_model}", flush=True)
    for binary in (tix, *hosts):
        version = subprocess.check_output([binary, "--version"], text=True).strip()
        print(version, flush=True)
    with tempfile.TemporaryDirectory(prefix="tix-agent-trace-") as directory:
        root = Path(directory).resolve()
        with fixture(root, tix, server) as env, installed(root, env, hosts, verify_copy=True):
            checkout = root / "checkout"
            command(["git", "init", checkout], env=env)
            command(["git", "-c", "user.name=Tixology Test", "-c", "user.email=test@example.test",
                     "commit", "--allow-empty", "-m", "Initial fixture"], cwd=checkout, env=env)
            pointer = root / "trace-identity.json"
            public_key = command([tix, "pubkey"], cwd=checkout, env=env)
            pointer.write_text(json.dumps({"profile": env.pop("TIXOLOGY_PROFILE"), "public_key": public_key}))
            pointer.chmod(0o600)
            env["TIXOLOGY_IDENTITY_FILE"] = str(pointer)
            for enabled in ((True,) if options.enabled_only else (False, True)):
                mode = "enable" if enabled else "disable"
                command([tix, "trace", mode], cwd=checkout, env=env)
                for host in hosts:
                    verify_host(host, root, checkout, tix, env, enabled, options.codex_model)
