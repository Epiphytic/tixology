"""Check command delivery during an installed agent-turn upgrade."""

import argparse
from contextlib import chdir, closing
import json
import os
from pathlib import Path
import re
import shlex
import sqlite3
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

from codex_hook_upgrade import Fixture as HookUpgradeFixture
from detached_recovery_upgrade import actor, execute, extract_snapshot, install, request, upgrade_versions
from run import native, worker


PREDECESSOR = "a215239fbc385e5cda34598cb2332677d55e8c48"
PROJECT = "installed-command-upgrade"
TASK = "original"
DEBUG = "TIXOLOGY_DEBUG_COMMAND_HISTORY"
PRIVATE = ("synthetic-argument", "synthetic-output", "synthetic-environment")
FIXTURE_GENERATION = "b" * 64
ITEM = {"id": "command-1", "type": "command_execution", "status": "failed", "exit_code": 7,
        "command": f"/bin/sh -lc 'git -c http.extraHeader={PRIVATE[0]}'",
        "aggregated_output": PRIVATE[1], "environment": {"FIXTURE": PRIVATE[2]}}
# Check bytes, including leading whitespace, the repeated item, and the final newline.
START = b'{"type":"thread.started","thread_id":"fixture"}\n'
COMMAND = b"  " + json.dumps({"type": "item.completed", "item": ITEM}).encode() + b"\n"
STDOUT = START + COMMAND + COMMAND + b'{"type":"turn.completed"}\n'


def private_environment(root):
    env = {"PATH": os.environ["PATH"], "HOME": str(root), "CODEX_HOME": str(root / "codex"),
           "XDG_CONFIG_HOME": str(root / "config"), "XDG_STATE_HOME": str(root / "state"),
           "XDG_CACHE_HOME": str(root / "cache"), "TMPDIR": str(root),
           "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
           "PYTHONDONTWRITEBYTECODE": "1", "HTTP_PROXY": "http://127.0.0.1:1",
           "HTTPS_PROXY": "http://127.0.0.1:1", "ALL_PROXY": "http://127.0.0.1:1",
           "NO_PROXY": "127.0.0.1", "npm_config_offline": "true",
           "DO_NOT_TRACK": "1", "WRANGLER_SEND_METRICS": "false"}
    (root / "codex").mkdir(mode=0o700)
    return env


def install_version(snapshot, market, env, version):
    plugin = install(snapshot, market, env)
    expected = Path(env["CODEX_HOME"]) / "plugins/cache/tixology/agent-turn" / version
    assert plugin == expected, f"expected the installed package at version {version}"
    assert HookUpgradeFixture.inventory(plugin) == HookUpgradeFixture.inventory(snapshot / "integrations/agent-turn")
    return plugin


def fixture_host():
    """Run the installed startup hook and emit one fixed Codex exec response."""
    assert sys.argv[2:] == ["exec", "--json"]
    assert "TIXOLOGY_LEASE_TOKEN" not in os.environ
    assert "TIXOLOGY_SECRET_KEY" not in os.environ
    hook = Path(os.environ["TIXOLOGY_TURN_HOOK"]).with_name("intake-hook.py")
    event = {"hook_event_name": "SessionStart", "source": "startup",
             "session_id": "f21af5df-2222-4444-aaaa-202020202020"}
    response = execute([sys.executable, hook], os.environ, body=json.dumps(event))
    assert json.loads(response)["hookSpecificOutput"]["hookEventName"] == "SessionStart"
    sys.stdout.buffer.write(STDOUT)


def prepare_host(root, env):
    checkout = root / "checkout"
    execute(["git", "init", "--quiet", checkout], env)
    host = root / "codex-host" / "codex"
    host.parent.mkdir()
    command = shlex.join([sys.executable, str(Path(__file__).resolve()), "fixture-host"])
    host.write_text(f'#!/bin/sh\nexec {command} "$@"\n')
    host.chmod(0o700)
    return checkout, host


def launch(plugin, host, env, cwd, *, debug):
    args = [sys.executable, plugin / "scripts/agent-launch.py", "--", host, "exec", "--json"]
    scope = {**env, DEBUG: "1"} if debug else env
    result = subprocess.run(args, env=scope, cwd=cwd, stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=30)
    assert result.returncode == 0, f"installed launcher {plugin.name} exited {result.returncode}"
    assert result.stdout == STDOUT, "launcher changed the host stdout bytes"
    check_redaction(result.stderr)


def check_redaction(data):
    assert all(marker.encode() not in data for marker in PRIVATE), "private host data persisted"


def queue(env):
    [database] = (Path(env["XDG_STATE_HOME"]) / "tixology/action-outbox").glob("*.sqlite3")
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
        rows = db.execute("SELECT run, kind, body, delivery, reason FROM queue ORDER BY sequence").fetchall()
    return rows


def run_rows(rows, task, generation):
    [(run, _, raw, _, _)] = [row for row in rows if row[1] == "registration"]
    binding = json.loads(raw)
    assert binding["task"] == task and binding["generation"] == generation
    assert binding["run_id"] == run and binding["host"] == "codex"
    assert all(row[0] == run for row in rows)
    check_redaction(json.dumps(rows).encode())
    return run


def observed_command(rows):
    [body] = [json.loads(raw) for _, kind, raw, _, _ in rows if kind == "command_execution"]
    [event] = body["events"]
    payload = event["payload"]
    assert set(payload) == {"command", "exit_code", "completed_at_ms"}
    assert payload["command"] == "git [redacted]" and payload["exit_code"] == 7
    assert type(payload["completed_at_ms"]) is int and payload["completed_at_ms"] > 0
    return event


def upgrade_launches(root, prior, current, env, task, *, check=None):
    checkout, host = prepare_host(root, env)
    market = root / "marketplace"
    before, after = upgrade_versions(prior, current)
    old = install_version(prior, market, env, before)
    binding = Path(env["TIXOLOGY_TURN_BINDING"])
    original = binding.read_bytes()
    generation = json.loads(original)["generation"]
    launch(old, host, env, checkout, debug=True)
    retained = queue(env)
    old_run = run_rows(retained, task, generation)
    assert {row[1] for row in retained} >= {"registration", "run_start", "run_end"}
    assert all(row[1] != "command_execution" and row[3:] == ("accepted", None) for row in retained)
    receipt = binding.with_suffix(".json.session.json")
    old_receipt = receipt.read_bytes()
    if check is not None:
        check(retained, None)

    new = install_version(current, market, env, after)
    assert binding.read_bytes() == original and receipt.read_bytes() == old_receipt
    assert queue(env) == retained, "upgrade removed predecessor activity state"
    launch(new, host, env, checkout, debug=True)
    enabled = queue(env)[len(retained):]
    new_run = run_rows(enabled, task, generation)
    assert old_run != new_run
    assert all(row[3:] == ("accepted", None) for row in enabled)
    event = observed_command(enabled)
    expected = {"run_id": new_run, "generation": generation, "event_id": event["event_id"], **event["payload"]}
    if check is not None:
        check(retained + enabled, expected)

    launch(new, host, env, checkout, debug=False)
    successful = queue(env)
    disabled = successful[len(retained) + len(enabled):]
    run_rows(disabled, task, generation)
    assert all(row[1] != "command_execution" and row[3:] == ("accepted", None) for row in disabled)
    assert successful[:len(retained)] == retained
    assert binding.read_bytes() == original
    stale = binding.with_name("wrong-generation.json")
    wrong_generation = "0" * 64 if generation != "0" * 64 else "1" * 64
    stale.write_text(json.dumps({**json.loads(original), "generation": wrong_generation}))
    stale.chmod(0o600)
    launch(new, host, {**env, "TIXOLOGY_TURN_BINDING": str(stale)}, checkout, debug=True)
    rejected = queue(env)[len(successful):]
    run_rows(rejected, task, wrong_generation)
    observed_command(rejected)
    assert all(row[3:] == ("undelivered", "action_stale_claim") for row in rejected)
    if check is not None:
        check(successful, expected)
    return len(STDOUT), len(successful)


def exercise_signed(root, cli, env, origin, prior, current):
    env = {**env, "TIXOLOGY_ORIGIN": origin, "TIXOLOGY_PROJECT": PROJECT,
           "TIXOLOGY_TURN_BINARY": str(cli)}
    operator, holder = actor(env, 1), actor(env, 2)
    keys = [execute([cli, "key", "import"], scope, body=f"{number:064x}\n").strip()
            for number, scope in enumerate((operator, holder), 1)]
    request(cli, operator, "POST", "/bootstrap", {"recipient": keys[0]})
    for task in (TASK, "other"):
        request(cli, operator, "POST", "/nodes", {"id": task, "path": f"/task/{task}/", "title": task})
    request(cli, operator, "POST", "/grants", {"id": "holder", "parent_id": "root-task",
            "recipient": keys[1], "branch": f"/task/{TASK}/", "actions": ["read", "claim"]})
    binding = root / "binding.json"
    claim = json.loads(execute([cli, "claim-next", "--lease-seconds", "900", "--turn-binding", binding], holder))
    assert claim["task"]["id"] == TASK and "token" not in claim
    original = json.loads(binding.read_text())
    assert (original["claim"], original["generation"]) == (claim["claim_id"], claim["generation"])
    history = "/command-executions"
    route = f"/tasks/{TASK}"

    def check(rows, expected):
        read_history = request(cli, holder, "GET", route + history)
        latest = request(cli, holder, "GET", route + history + "/latest")
        other = request(cli, operator, "GET", "/tasks/other" + history)
        actions = request(cli, holder, "GET", route + "/actions")
        check_redaction(json.dumps([read_history, latest, actions]).encode())
        assert other["graph"]["@graph"] == []
        records = read_history["graph"]["@graph"]
        assert latest["graph"]["@graph"] == records
        if expected is None:
            assert records == []
        else:
            [record] = records
            assert {key: record[key] for key in expected} == expected
        recorded = {(action["binding"]["run_id"], action["event_id"]) for action in actions["actions"]}
        delivered = {(run, event["event_id"]) for run, kind, raw, _, _ in rows if kind != "registration"
                     for event in json.loads(raw)["events"]}
        assert recorded == delivered and len(actions["actions"]) == len(delivered)

    return upgrade_launches(root, prior, current, {**holder, "TIXOLOGY_TURN_BINDING": str(binding)},
                            TASK, check=check)


def exercise_fixture(root, prior, current, env):
    # Reuse the shared CLI fixture for the offline smoke check. The signed modes
    # below use the real CLI and both actual data stores.
    from agent_turn import AgentTurn

    fixture = AgentTurn()
    with patch.dict(os.environ, env, clear=True), patch.object(tempfile, "tempdir", str(root)):
        fixture.setUp()
    try:
        fixture.binding.write_text(json.dumps({"project": "p", "ticket": "t", "claim": "c",
            "origin": "https://example.invalid", "signer": "a" * 64, "generation": FIXTURE_GENERATION}))
        original_cli = fixture.env["TIXOLOGY_TURN_BINARY"]
        wrapper = root / "tix"
        command = shlex.join([sys.executable, str(Path(__file__).resolve()), "fixture-cli", original_cli])
        wrapper.write_text(f'#!/bin/sh\nexec {command} "$@"\n')
        wrapper.chmod(0o700)
        scope = {**fixture.env, "TEST_ACTIONS_LOG": str(root / "actions.jsonl"),
                 "TIXOLOGY_TURN_BINARY": str(wrapper)}
        return upgrade_launches(root, prior, current, scope, "t")
    finally:
        fixture.doCleanups()


def fixture_cli(original, args):
    if args[4:] == ["request", "POST", "/tasks/t/actions/runs", "--json", "-"]:
        body = sys.stdin.buffer.read()
        if json.loads(body)["generation"] != FIXTURE_GENERATION:
            print('tix: HTTP 409 Conflict\n{"code":"action_stale_claim"}', file=sys.stderr)
            return 1
        return subprocess.run([original, *args], input=body).returncode
    os.execv(original, [original, *args])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("install", "fixture", "native", "workerd"))
    candidate = parser.add_mutually_exclusive_group(required=True)
    candidate.add_argument("--current", help="full Git commit ID of the candidate")
    candidate.add_argument("--current-snapshot", type=Path, help="tar archive of the candidate marketplace")
    parser.add_argument("--current-sha256", help="pinned digest for --current-snapshot")
    parser.add_argument("--cli", type=Path, help="built tix binary for signed checks")
    parser.add_argument("--native", type=Path, help="built tixology-native binary")
    parser.add_argument("--worker-config", type=Path, help="local Wrangler config for the built Worker")
    args = parser.parse_args()
    if args.current_snapshot and re.fullmatch(r"[0-9a-f]{64}", args.current_sha256 or "") is None:
        parser.error("--current-snapshot requires a full lowercase --current-sha256")
    if args.current and args.current_sha256:
        parser.error("--current-sha256 requires --current-snapshot")
    hosts = {"native": args.native, "workerd": args.worker_config}
    if args.mode in hosts:
        if not args.cli or not hosts[args.mode]:
            parser.error("signed mode needs --cli and the prebuilt binary or Worker config")
        if (sys.platform != "linux" or os.environ.get("TIX_QA_PRIVATE_SESSION") != "1"
                or not os.environ.get("DBUS_SESSION_BUS_ADDRESS")):
            parser.error("run signed mode in a disposable Linux Secret Service session")
        backend_path = hosts[args.mode].resolve(strict=True)
        cli = args.cli.resolve(strict=True)
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="tix-command-upgrade-") as temporary:
        root = Path(temporary).resolve()
        prior, current = root / "prior", root / "current"
        extract_snapshot(prior, revision=PREDECESSOR)
        extract_snapshot(current, revision=args.current, snapshot=args.current_snapshot, digest=args.current_sha256)
        before, after = upgrade_versions(prior, current)
        assert before == "0.13.4", "expected the pinned predecessor without command capture"
        env = private_environment(root)
        # Run Codex's marketplace commands outside any enrolled project checkout.
        with chdir(root):
            if args.mode == "install":
                market = root / "marketplace"
                install_version(prior, market, env, before)
                install_version(current, market, env, after)
                detail = "distinct cache paths match both snapshots"
            elif args.mode == "fixture":
                size, rows = exercise_fixture(root, prior, current, env)
                detail = f"4 fixture launches, {size} stdout bytes each, {rows} accepted outbox rows"
            else:
                for key in ("DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR", "npm_config_cache"):
                    if key in os.environ:
                        env[key] = os.environ[key]
                backend = (native(root / "db", executable=backend_path, environment=env) if args.mode == "native"
                           else worker(root / "db", config=backend_path))
                with patch.dict(os.environ, env, clear=True), backend as origin:
                    size, rows = exercise_signed(root, cli, env, origin, prior, current)
                detail = f"4 fixture launches, {size} stdout bytes each, {rows} accepted outbox rows"
    print(f"{args.mode}: agent-turn {before} to {after}, {detail}, {time.monotonic() - started:.2f}s")


if __name__ == "__main__":
    if sys.argv[1:2] == ["fixture-host"]:
        fixture_host()
    elif sys.argv[1:2] == ["fixture-cli"]:
        sys.exit(fixture_cli(sys.argv[2], sys.argv[3:]))
    else:
        main()
