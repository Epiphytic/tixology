"""Exercise installed agent plugins with real model turns and a disposable native service.

Usage: python3 qa/live_agent_turn.py /path/to/tixology /path/to/tixology-native
Requires an isolated macOS VM with TIX_QA_MACOS_VM=1, a dedicated TIXOLOGY_QA_CODEX_API_KEY for Codex, authenticated claude/agy,
and no installed agy agent-turn plugin.
Only fixed smoke-test prompts are sent to the model providers.
"""

import argparse
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import time

from agent_turn import HOOK, PLUGIN
from macos_keychain import fixture_keychain

ROOT = PLUGIN.parents[1]
LAUNCHER = HOOK.with_name("agent-launch.py")
PROJECT = "agent-turn-fixture"
HOSTS = ("codex", "claude", "agy")
CODEX_TOOL_CREDENTIAL_POLICY = ('-c', 'shell_environment_policy.exclude=["CODEX_API_KEY"]')
COMMENTS = {
    "codex": "Codex turn finished.",
    "claude": "Claude Code turn finished.",
    "agy": "Antigravity turn finished.",
}


def codex_environment(env, *, execution=False):
    private_keys = {"OPENAI_API_KEY", "CODEX_API_KEY", "TIXOLOGY_QA_CODEX_API_KEY"}
    result = {key: value for key, value in env.items() if key not in private_keys}
    if execution:
        key = os.environ.get("TIXOLOGY_QA_CODEX_API_KEY")
        if not key:
            raise RuntimeError("Set TIXOLOGY_QA_CODEX_API_KEY for the isolated Codex QA execution")
        result["CODEX_API_KEY"] = key
    return result


def command(args, *, env, cwd=None, data=None, timeout=30):
    with subprocess.Popen(
        args, env=env, cwd=cwd, text=True, stdin=subprocess.PIPE,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
    ) as process:
        try:
            stdout, stderr = process.communicate(input=data or "", timeout=timeout)
        except BaseException:
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                process.communicate(timeout=8)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.communicate()
            raise
        if process.returncode:
            raise RuntimeError(f"{Path(args[0]).name} exited {process.returncode}: {stderr.strip()}")
    return stdout.strip()


@contextmanager
def fixture(root, tix, server):
    env = {key: value for key, value in os.environ.items() if not key.startswith("TIXOLOGY_")}
    env.pop("CLAUDECODE", None)
    with ExitStack() as cleanup:
        env.update(
            cleanup.enter_context(fixture_keychain(root)),
            TIXOLOGY_PROFILE="agent-turn-fixture",
            TIXOLOGY_PROJECT=PROJECT,
            TIXOLOGY_TURN_BINARY=str(tix),
            XDG_CONFIG_HOME=str(root / "config"),
            XDG_STATE_HOME=str(root / "state"),
        )
        operator = command([tix, "key", "generate"], env=env)
        service = subprocess.Popen(
            [server, "--db-dir", root / "db", "--port", "0"],
            env={**env, "TIXOLOGY_OPERATOR": operator}, stdout=subprocess.PIPE, text=True,
        )

        def stop_service():
            service.terminate()
            try:
                service.wait(timeout=10)
            except subprocess.TimeoutExpired:
                service.kill()
                service.wait()
            finally:
                service.stdout.close()

        cleanup.callback(stop_service)
        if not select.select([service.stdout], [], [], 20)[0]:
            raise TimeoutError("fixture native server did not announce an address")
        address = service.stdout.readline().strip()
        if not address.startswith("127.0.0.1:"):
            raise RuntimeError(f"unexpected fixture address: {address}")
        env["TIXOLOGY_ORIGIN"] = "http://" + address
        command([tix, "bootstrap"], env=env)
        yield env


@contextmanager
def installed(root, env, hosts, verify_copy=False):
    with ExitStack() as cleanup:
        if "codex" in hosts:
            isolated_home = root / "codex-home"
            isolated_home.mkdir(mode=0o700)
            codex_env = {**codex_environment(env), "CODEX_HOME": str(isolated_home)}
            command(["codex", "plugin", "marketplace", "add", ROOT], env=codex_env)
            command(["codex", "plugin", "add", "agent-turn@tixology"], env=codex_env)
            if verify_copy:
                copies = list((isolated_home / "plugins" / "cache").glob("**/trace-hook.py"))
                assert len(copies) == 1, "expected one freshly installed trace hook"
                for relative in (
                    "scripts/trace-hook.py", "scripts/trace_context.py", "scripts/turn_binding.py",
                    "scripts/turn-update.py", "hooks/hooks.json",
                ):
                    source = PLUGIN / relative
                    installed_file = copies[0].parents[1] / relative
                    assert installed_file.read_bytes() == source.read_bytes(), relative
            env["CODEX_HOME"] = str(isolated_home)
        if "agy" in hosts:
            plugins = json.loads(command(["agy", "plugin", "list", "--json"], env=env))
            if any(plugin.get("name") == "agent-turn" for plugin in plugins):
                raise RuntimeError("the live test requires that agy agent-turn is not already installed")
            command(["agy", "plugin", "install", PLUGIN], env=env)
            cleanup.callback(command, ["agy", "plugin", "uninstall", "agent-turn"], env=env)
        yield


def agent(host, cwd, env, expected, prior_marker=None):
    prompt = f"Do not use tools. Reply exactly {expected}."
    if prior_marker:
        prompt = (f"Do not use tools. If you have already said {prior_marker} earlier in this "
                  f"conversation, reply OLD. Otherwise reply exactly {expected}.")
    started = time.monotonic()
    launcher = [sys.executable, LAUNCHER, "--"]
    if host == "codex":
        response = command([
            *launcher, "codex", "exec", "--skip-git-repo-check", "--dangerously-bypass-hook-trust",
            "--ephemeral", "--sandbox", "read-only", "--json", *CODEX_TOOL_CREDENTIAL_POLICY, prompt,
        ], cwd=cwd, env=codex_environment(env, execution=True), timeout=90)
        events = [json.loads(line) for line in response.splitlines()]
        session = next(event["thread_id"] for event in events if event["type"] == "thread.started")
        answer = [
            event["item"]["text"] for event in events
            if event["type"] == "item.completed" and event["item"]["type"] == "agent_message"
        ][-1]
    elif host == "claude":
        response = command([
            *launcher, "claude", "--plugin-dir", PLUGIN, "--setting-sources", "project", "--strict-mcp-config",
            "--no-session-persistence", "--tools", "", "--permission-mode", "auto", "-p",
            "--output-format", "json", prompt,
        ], cwd=cwd, env=env, timeout=90)
        result = json.loads(response)
        session, answer = result["session_id"], result["result"]
    else:
        answer = command([*launcher, "agy", "--print", prompt, "--print-timeout", "60s"], cwd=cwd, env=env, timeout=90)
        session = None
    if answer.strip() != expected:
        raise RuntimeError(f"{host} did not return expected smoke marker {expected!r}")
    print(f"{host} returned {expected} in {time.monotonic() - started:.2f}s", flush=True)
    return session


def verify_host(host, root, tix, env):
    def request(method, route, data=None):
        args = [tix, "request", method, route]
        return json.loads(command(args if data is None else [*args, "--json", "-"],
                                  env=env, data=None if data is None else json.dumps(data)))

    def state(ticket):
        return request("GET", f"/tasks/{ticket}/status")["status"]

    def updates(ticket):
        return request("GET", f"/tasks/{ticket}/turns")["updates"]

    def seed(ticket):
        request("POST", "/nodes", {"id": ticket, "path": f"/task/{ticket}/", "title": "Agent smoke test"})

    def claim(ticket, path):
        command([tix, "claim-next", "--lease-seconds", "300", "--turn-binding", path], env=env)
        binding = json.loads(path.read_text())
        assert binding["project"] == PROJECT and binding["ticket"] == ticket, binding
        return {**env, "TIXOLOGY_TURN_BINDING": str(path)}, binding

    def status_json(turn_env):
        return json.loads(command([sys.executable, HOOK, "status"], env=turn_env))

    workspace = root / f"{host}-first"
    workspace.mkdir()
    first = host + "-first"
    seed(first)
    current_env, binding = claim(first, root / f"{first}.json")
    agent(host, workspace, current_env, "COMMENTED")
    assert state(first) == "claimed"
    saved = updates(first)
    assert len(saved) == 1 and saved[0]["comment"] == COMMENTS[host] and saved[0]["state"] is None, saved

    # Re-deliver via the real signed command to exercise service deduplication.
    duplicate = {**binding, "turn_id": saved[0]["turn_id"], "comment": saved[0]["comment"]}
    command([tix, "turn-update", "--stdin"], env=current_env, data=json.dumps(duplicate))
    assert updates(first) == saved

    completed_env = {**current_env, "TIXOLOGY_TURN_STATE": "completed", "TIXOLOGY_TURN_COMMENT": "Verified smoke test."}
    old_session = agent(host, workspace, completed_env, "FINISHED")
    completed = status_json(current_env)
    assert completed[-1]["state"] == "completed" and completed[-1]["delivery"] == "accepted", completed
    assert state(first) == "completed"
    audit = updates(first)
    assert len(audit) == 2 and audit[-1]["comment"] == "Verified smoke test." and audit[-1]["state"] == "completed", audit

    # Only launch the successor after the accepted completion and service check.
    next_workspace = root / f"{host}-next"
    next_workspace.mkdir()
    second = host + "-next"
    seed(second)
    next_env, _ = claim(second, root / f"{second}.json")
    new_session = agent(host, next_workspace, next_env, "FRESH", prior_marker="FINISHED")
    new_audit = updates(second)
    assert len(new_audit) == 1 and new_audit[0]["state"] is None, new_audit
    if host == "agy":
        old_session, new_session = (row["turn_id"].split(":")[1] for row in (audit[-1], new_audit[0]))
    assert old_session != new_session
    # Release the fixture worker's remaining live claim before the next host.
    next_event = {**json.loads(Path(next_env["TIXOLOGY_TURN_BINDING"]).read_text()),
                  "turn_id": "fixture:cleanup", "comment": "Fixture cleanup.", "state": "completed"}
    command([tix, "turn-update", "--stdin"], env=next_env, data=json.dumps(next_event))
    print(f"{host} verified signed comment, replay, completion, and fresh successor", flush=True)


def verify_loop(root, tix, env):
    workspace = root / "loop-workspace"
    workspace.mkdir()
    state = root / "loop-state"
    state.mkdir(mode=0o700)
    tasks = ("loop-first", "loop-next")
    for ticket in tasks:
        command([tix, "request", "POST", "/nodes", "--json", "-"], env=env,
                data=json.dumps({"id": ticket, "path": f"/task/loop/{ticket}/", "title": "Live loop fixture"}))
    pointer = root / "worker-identity.json"
    result = command([
        tix, "subagent", "new", "--operation", "live-loop-worker", "--nogrants",
        "--identity-out", pointer,
        "--grant", "read:/task/loop/", "--grant", "claim:/task/loop/",
    ], env=env)
    worker = json.loads(result)["identity"]
    worker_env = {**env, "TIXOLOGY_IDENTITY_FILE": str(pointer)}
    worker_env.pop("TIXOLOGY_PROFILE", None)
    prompt = (
        "This is a disposable local Tixology test. Review the claimed fixture task by running "
        'cat "$TIXOLOGY_CLAIM_CONTEXT". If it is a Live loop fixture, '
        'run python3 "$TIXOLOGY_TURN_HOOK" prepare-completion "Verified live worker." '
        "using Bash. Actually run both commands. Then finish with the task ID. "
        "Do not run other commands."
    )
    started = time.monotonic()
    output = command([
        sys.executable, LAUNCHER, "--loop", state, "--max-tickets", "2", "--",
        "claude", "--plugin-dir", PLUGIN, "--setting-sources", "project", "--strict-mcp-config",
        "--no-session-persistence", "--tools", "Bash", "--allowedTools", "Bash(cat *)",
        "Bash(python3 * prepare-completion *)", "--permission-mode", "auto", "--verbose",
        "--output-format", "stream-json", "-p", prompt,
    ], cwd=workspace, env=worker_env, timeout=150)
    events = [json.loads(line) for line in output.splitlines()]
    sessions = [
        event["session_id"] for event in events if event["type"] == "system" and event["subtype"] == "init"
    ]
    assert len(sessions) == 2 and len(set(sessions)) == 2, sessions
    for ticket in tasks:
        rows = json.loads(command([tix, "request", "GET", f"/tasks/{ticket}/turns"], env=env))["updates"]
        assert len(rows) == 1 and rows[0]["state"] == "completed", rows
        assert rows[0]["owner"] == worker["public_key"] and rows[0]["comment"] == "Verified live worker.", rows
    assert not list(state.iterdir()), "verified ticket state directories should be removed"
    retired = subprocess.run([tix, "pubkey"], env=worker_env, capture_output=True, text=True)
    assert retired.returncode != 0, "managed signer remained after its last verified ticket"
    print(f"Claude worker loop verified two fresh sessions, signed completions, and key cleanup "
          f"in {time.monotonic() - started:.2f}s", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tix", type=Path)
    parser.add_argument("server", type=Path)
    parser.add_argument("--host", choices=HOSTS, action="append")
    parser.add_argument("--worker-loop", action="store_true", help="only verify the supervised Claude worker loop")
    options = parser.parse_args()
    if options.worker_loop and options.host:
        parser.error("--worker-loop already selects Claude Code")
    hosts = () if options.worker_loop else options.host or HOSTS
    with tempfile.TemporaryDirectory(prefix="tix-agent-turn-") as directory:
        root = Path(directory).resolve()
        tix = options.tix.resolve(strict=True)
        server = options.server.resolve(strict=True)
        with fixture(root, tix, server) as env, installed(root, env, hosts):
            for host in hosts:
                verify_host(host, root, tix, env)
            if options.worker_loop:
                verify_loop(root, tix, env)
