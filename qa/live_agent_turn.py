"""Exercise installed agent plugins with real model turns and a disposable native service.

Usage: python3 qa/live_agent_turn.py /path/to/tixology /path/to/tixology-native
Requires macOS, authenticated codex/claude/agy, and no installed agy agent-turn plugin.
Only fixed smoke-test prompts are sent to the model providers.
"""

import argparse
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import secrets
import select
import shutil
import subprocess
import sys
import tempfile
import time

from agent_turn import HOOK, PLUGIN

ROOT = PLUGIN.parents[1]
LAUNCHER = HOOK.with_name("agent-launch.py")
SECURITY = "/usr/bin/security"
PROJECT = "agent-turn-fixture"
HOSTS = ("codex", "claude", "agy")
COMMENTS = {
    "codex": "Codex turn finished.",
    "claude": "Claude Code turn finished.",
    "agy": "Antigravity turn finished.",
}


def command(args, *, env, cwd=None, data=None, timeout=30):
    result = subprocess.run(
        args, env=env, cwd=cwd, text=True, capture_output=True, timeout=timeout,
        input=data if data is not None else "",
    )
    if result.returncode:
        raise RuntimeError(f"{Path(args[0]).name} exited {result.returncode}: {result.stderr.strip()}")
    return result.stdout.strip()


@contextmanager
def fixture(root, tix, server):
    env = {key: value for key, value in os.environ.items() if not key.startswith("TIXOLOGY_")}
    env.pop("CLAUDECODE", None)
    with ExitStack() as cleanup:
        keychain = root / "fixture.keychain-db"
        password = secrets.token_hex(16)
        command([SECURITY, "create-keychain", "-p", password, keychain], env=env)
        cleanup.callback(command, [SECURITY, "delete-keychain", keychain], env=env)
        command([SECURITY, "unlock-keychain", "-p", password, keychain], env=env)

        env.update(
            TIXOLOGY_KEYCHAIN=str(keychain),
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
            service.wait(timeout=10)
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
def installed(root, env, hosts):
    with ExitStack() as cleanup:
        if "codex" in hosts:
            current_home = Path(os.environ.get("CODEX_HOME", str(Path.home() / ".codex")))
            isolated_home = root / "codex-home"
            isolated_home.mkdir(mode=0o700)
            authentication = current_home / "auth.json"
            if authentication.is_file():
                shutil.copyfile(authentication, isolated_home / "auth.json")
                (isolated_home / "auth.json").chmod(0o600)
            codex_env = {**env, "CODEX_HOME": str(isolated_home)}
            command(["codex", "plugin", "marketplace", "add", ROOT], env=codex_env)
            command(["codex", "plugin", "add", "agent-turn@tixology"], env=codex_env)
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
            "--ephemeral", "--sandbox", "read-only", "--json", prompt,
        ], cwd=cwd, env=env, timeout=90)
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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tix", type=Path)
    parser.add_argument("server", type=Path)
    parser.add_argument("--host", choices=HOSTS, action="append")
    options = parser.parse_args()
    hosts = options.host or HOSTS
    with tempfile.TemporaryDirectory(prefix="tix-agent-turn-") as directory:
        root = Path(directory).resolve()
        tix = options.tix.resolve(strict=True)
        server = options.server.resolve(strict=True)
        with fixture(root, tix, server) as env, installed(root, env, hosts):
            for host in hosts:
                verify_host(host, root, tix, env)
