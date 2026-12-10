"""Qualify command history on a bound dev tix or on disposable loopback SQLite."""

import argparse
from collections import Counter
from contextlib import closing, contextmanager
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import pty
import re
import shlex
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import tty
from urllib.parse import urlencode, urlsplit

from codex_delivery_probe import Handler
from run import native


DEV_ORIGIN = "https://tix.dev.epiphytic.org"
PROJECT = "dashboard-command-fixture"
FIRST = "first"
SECOND = "second"
HIDDEN = "hidden"
MARKER = "sk-fixture-command-qualification-000000"
COMMANDS = ["git --version", "git --version", "git --version; exit 7",
            f"git -c fixture.token={MARKER} --version"]
CODES = [0, 0, 7, 0]
HISTORY = "/command-executions"
VIEWS = (HISTORY, HISTORY + "/latest", "/status?include=latest-command")
ASSIGNMENT = {FIRST: "First qualification assignment b2fb81", SECOND: "Second qualification assignment 13a0c9"}


def elapsed_ms(start):
    return round((time.monotonic() - start) * 1000)


@contextmanager
def serving(handler):
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        origin = f"http://127.0.0.1:{server.server_port}"
        thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        try:
            yield server, origin
        finally:
            server.shutdown()
            thread.join()


class ServiceRelay:
    """Forward signed requests and optionally close after committing a command batch."""

    def __init__(self):
        self.upstream = None
        self.drop = False
        self.counts = Counter()
        self.lost = {}
        self.recovered = set()
        self.lock = threading.Lock()

    def handler(self):
        relay = self

        class Relay(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def forward(self):
                if not self.path.startswith(f"/projects/{PROJECT}/") or relay.upstream is None:
                    self.send_error(403)
                    return
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                payload = json.loads(body) if body and self.path.endswith("/actions") else {}
                command = self.command == "POST" and any(
                    event["type"] == "command_execution" for event in payload.get("events", [])
                )
                with relay.lock:
                    relay.counts[f"{self.command} {self.path.split('?')[0]}"] += 1
                with closing(http.client.HTTPConnection("127.0.0.1", relay.upstream, timeout=5)) as upstream:
                    upstream.request(self.command, self.path, body, dict(self.headers))
                    response = upstream.getresponse()
                    data = response.read()
                    status = response.status
                    content_type = response.getheader("Content-Type", "application/json")
                if command and 200 <= status < 300:
                    assert MARKER.encode() not in body + data
                    key = (self.path, body)
                    receipt = json.loads(data)
                    with relay.lock:
                        if relay.drop:
                            previous, count = relay.lost.get(key, (receipt, 0))
                            assert receipt == previous, "service changed the committed command receipt"
                            relay.lost[key] = (receipt, count + 1)
                            self.close_connection = True
                            return
                        if key in relay.lost:
                            assert receipt == relay.lost[key][0], "service changed the recovered command receipt"
                            relay.recovered.add(key)
                try:
                    self.send_response(status)
                    self.send_header("Content-Type", content_type)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            do_GET = do_POST = forward

        return Relay


def signed(cli, args, env, data=None, *, denied=False):
    result = subprocess.run([cli, *args], input=data, capture_output=True, text=True, env=env, timeout=10)
    assert MARKER not in result.stdout + result.stderr
    if denied:
        assert result.returncode and re.search(r"HTTP (403|404)\b", result.stderr), (
            f"expected a signed access denial for {args[-1]}"
        )
        return
    assert result.returncode == 0, f"signed {' '.join(map(str, args))} failed: {result.stderr.strip()}"
    return result.stdout


def request(cli, env, method, route, data=None):
    start = time.monotonic()
    args = ["request", method, route]
    if data is not None:
        args += ["--json", "-"]
    return json.loads(signed(cli, args, env, data)), elapsed_ms(start)


def history(cli, env, route):
    start = time.monotonic()
    path = route + HISTORY
    data, _ = request(cli, env, "GET", path)
    records = data["graph"]["@graph"]
    while cursor := data["next_cursor"]:
        data, _ = request(cli, env, "GET", path + "?" + urlencode({"after": cursor}))
        records.extend(data["graph"]["@graph"])
    return records, elapsed_ms(start)


def provider(commands, stalled, stop, ticket, assignments=ASSIGNMENT):
    class Responses(Handler):
        calls = 0

        def do_POST(self):
            if self.headers.get("Authorization") or self.path != "/v1/responses":
                self.send_error(403)
                return
            size = int(self.headers.get("Content-Length", 0))
            if not 0 < size <= 2**20:
                self.send_error(413)
                return
            body = self.rfile.read(size)
            call = type(self).calls
            type(self).calls += 1
            if ticket and call == 0 and any(
                    (marker.encode() in body) != (task == ticket) for task, marker in assignments.items()):
                self.send_error(422, "Codex received incorrect fixture assignment context")
                return
            if stalled is not None and call == 1:
                stalled.set()
                stop.wait(40)
                return
            if call > len(commands):
                self.send_error(429)
                return
            if call < len(commands):
                item = {"type": "function_call", "id": f"fc_{call}", "call_id": f"call_{call}",
                        "name": "exec_command", "status": "completed",
                        "arguments": json.dumps({"cmd": commands[call]})}
            else:
                item = {"type": "message", "id": "done", "role": "assistant", "status": "completed",
                        "content": [{"type": "output_text", "text": "Done.", "annotations": []}]}
            self.respond(f"resp_{call}", item)

    return Responses


def hook_flags(plugin):
    # Load the verified package's definitions as session flags. No hook trust or
    # profile settings are installed in the user's Codex home.
    def toml(value):
        if isinstance(value, list):
            return "[" + ", ".join(map(toml, value)) + "]"
        if isinstance(value, dict):
            return "{" + ", ".join(f"{key} = {toml(item)}" for key, item in value.items()) + "}"
        if isinstance(value, str):
            return json.dumps(value)
        return str(value)

    hooks = json.loads((plugin / "hooks/hooks.json").read_text())["hooks"]
    for event, groups in hooks.items():
        for group in groups:
            for hook in group["hooks"]:
                hook["command"] = hook["command"].replace('${CLAUDE_PLUGIN_ROOT}', '${TIXOLOGY_QUAL_PLUGIN}')
        yield from ("-c", f"hooks.{event}={toml(groups)}")


def kill_group(process, sig):
    try:
        os.killpg(process.pid, sig)
    except ProcessLookupError:
        pass


def host_launch(plugin, mode, root, env, *, loopback, assignment=None):
    kill = mode == "kill"
    commands = ["false"] if mode == SECOND else COMMANDS
    expected = [1] if mode == SECOND else CODES[:1] if kill else CODES
    stalled = threading.Event() if kill else None
    stop = threading.Event()
    ticket, markers = assignment or ((SECOND if mode == SECOND else FIRST) if loopback else None, ASSIGNMENT)
    responses = provider(commands, stalled, stop, ticket, markers)
    isolated = loopback or assignment is not None
    pid_file = root / "host.pid"
    tap = root / "codex"
    codex = shutil.which("codex")
    assert codex, "Codex CLI is required"
    tap.write_text(
        f'#!/bin/sh\ntest -t 0 || exit 92\nprintf "%s\\n" "$$" > {shlex.quote(str(pid_file))}\n'
        f'exec {shlex.quote(codex)} "$@"\n'
    )
    tap.chmod(0o700)
    env = {**env, "TIXOLOGY_DEBUG_COMMAND_HISTORY": "" if mode == "disabled" else "1"}
    if isolated:
        env["TIXOLOGY_QUAL_PLUGIN"] = str(plugin)
    with serving(responses) as (_, provider_origin), (root / "host-stderr").open("w+b") as stderr:
        args = [
            sys.executable, "-u", plugin / "scripts/agent-launch.py", "--", tap, "exec",
            "--dangerously-bypass-hook-trust", "--ephemeral", "--json",
            "--color", "never", "--sandbox", "read-only", "--ignore-rules",
            "-c", 'model_provider="fixture"', "-c", 'model="gpt-5.4"',
            "-c", 'model_providers.fixture.name="fixture"',
            "-c", f'model_providers.fixture.base_url="{provider_origin}/v1"',
            "-c", 'model_providers.fixture.wire_api="responses"',
            "-c", "model_providers.fixture.request_max_retries=0",
            "-c", "model_providers.fixture.stream_max_retries=0",
            "-c", "analytics.enabled=false", "-c", "feedback.enabled=false",
            "-c", "check_for_update_on_startup=false",
        ]
        if isolated:
            args += ["--ignore-user-config", "--disable", "plugins", "--disable", "apps",
                     "--disable", "shell_snapshot", "-c", "mcp_servers={}", *hook_flags(plugin)]
        args += ["Run the qualification fixture."]
        observed = []
        session = None
        start = time.monotonic()
        master, slave = pty.openpty()
        try:
            tty.setraw(slave)
            with subprocess.Popen(args, env=env, stdin=slave, stdout=subprocess.PIPE,
                                  stderr=stderr, start_new_session=True) as launcher:
                watchdog = threading.Timer(40, kill_group, args=(launcher, signal.SIGKILL))
                watchdog.start()
                try:
                    for line in launcher.stdout:
                        event = json.loads(line)
                        item = event.get("item", {})
                        if event["type"] == "thread.started":
                            assert session is None
                            session = event["thread_id"]
                        if event["type"] == "item.completed" and item.get("type") == "command_execution":
                            observed.append(item["exit_code"])
                            if kill:
                                assert stalled.wait(6), "Codex did not reach the blocked second response"
                                os.kill(int(pid_file.read_text()), signal.SIGKILL)
                    outcome = launcher.wait()
                except BaseException:
                    kill_group(launcher, signal.SIGKILL)
                    raise
                finally:
                    watchdog.cancel()
                    watchdog.join()
        finally:
            os.close(slave)
            os.close(master)
            stop.set()
        runtime_ms = elapsed_ms(start)
        stderr.seek(0)
        diagnostic = stderr.read().decode(errors="replace").replace(MARKER, "[fixture marker]")
    assert observed == expected and outcome == (137 if kill else 0), (
        f"{mode}: expected {expected}, got {observed}, launcher exit {outcome}\n{diagnostic}"
    )
    assert session and pid_file.is_file(), "the fresh Codex process was not observed on the PTY"
    if not kill:
        binding = Path(env["TIXOLOGY_TURN_BINDING"])
        receipt = json.loads(binding.with_name(binding.name + ".session.json").read_text())
        assert receipt["session"] == session and receipt["binding"]["ticket"] == json.loads(
            binding.read_bytes())["ticket"]
    return session, {"mode": mode, "codex_exit": outcome, "executions": observed, "pty": True,
                     "runtime_ms": runtime_ms, "provider_requests": responses.calls}


def run(plugin, mode, root, env, *, fault=None, assignment=None):
    cli = env["TIXOLOGY_TURN_BINARY"]
    binding = json.loads(Path(env["TIXOLOGY_TURN_BINDING"]).read_bytes())
    task = binding["ticket"]
    if fault is None:
        assert (binding["origin"], binding["project"]) == (DEV_ORIGIN, "tixology")
    else:
        assert (binding["origin"], binding["project"]) == (env["TIXOLOGY_ORIGIN"], PROJECT)
    requests_at_start = fault("status")["requests"] if fault else 0
    signed(cli, ["session", "check"], env)
    status = json.loads(signed(cli, ["status", task], env))
    assert status["status"] == "claimed" and status["generation"] == binding["generation"]
    route = f"/tasks/{task}"
    before, _ = history(cli, env, route)
    known = {row["event_id"] for row in before}
    launch = root / mode
    launch.mkdir(mode=0o700)
    if fault is not None:
        before_host = fault("drop" if mode == "reconnect" else "status")["requests"]
    session, report = host_launch(plugin, mode, launch, env, loopback=fault is not None, assignment=assignment)
    if fault is not None:
        after_host = fault("restore" if mode == "reconnect" else "status")
        report["launcher_tix_http_requests"] = after_host["requests"] - before_host
    database, = (Path(env["XDG_STATE_HOME"]) / "tixology/action-outbox").glob("*.sqlite3")
    from activity import Outbox, receipt_matches, send_action

    outbox = Outbox(database.parent, database.stem)
    target = (binding["origin"], binding["signer"], binding["project"])
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
        run_id, = db.execute("SELECT id FROM runs ORDER BY rowid DESC LIMIT 1").fetchone()
        pending = db.execute("SELECT kind,reason FROM queue WHERE run=? AND delivery='pending'", (run_id,)).fetchall()
    lost = 0
    if fault is not None and mode == "reconnect":
        lost = after_host["lost"]
        assert lost and any(kind == "command_execution" and (reason or "").startswith("transport")
                            for kind, reason in pending), "no command batch was pending after a real socket close"
    recovery_ms = None
    recovered = False
    if pending:
        resumed = time.monotonic()
        deadline = resumed + 10

        def send_exact(action_route, payload):
            assert action_route in {route + "/actions", route + "/actions/runs"}
            return send_action(cli, binding["origin"], binding["project"], env, deadline, action_route, payload)

        assert outbox.flush(*target, send_exact, deadline=deadline, run=run_id), "private outbox did not recover"
        recovery_ms = elapsed_ms(resumed)
        if lost:
            recovered = fault("status")["recovered"]
            assert recovered, "outbox retry did not receive the original committed receipt"
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
        assert all(MARKER not in body for body, in db.execute("SELECT body FROM queue"))
        assert not db.execute("SELECT 1 FROM queue WHERE delivery!='accepted'").fetchone()
        counts = dict(db.execute("SELECT kind,count(*) FROM queue WHERE run=? GROUP BY kind", (run_id,)))
        batches = db.execute("SELECT body FROM queue WHERE run=? AND kind='command_execution'", (run_id,)).fetchall()
    for file in database.parent.glob(database.name + "*"):
        assert MARKER.encode() not in file.read_bytes()

    records, history_ms = history(cli, env, route)
    added = [row for row in records if row["event_id"] not in known]
    expected = [] if mode == "disabled" else report["executions"][::-1]
    assert [row for row in records if row["event_id"] in known] == before
    assert sum(len(json.loads(body)["events"]) for body, in batches) == len(expected)
    assert [row["exit_code"] for row in added] == expected
    assert all(row["command"] == ("[redacted]" if mode == SECOND else "git [redacted]") and
               row["generation"] == binding["generation"] and row["run_id"] == run_id for row in added)
    assert len({row["event_id"] for row in records}) == len(records)
    latest, latest_ms = request(cli, env, "GET", route + VIEWS[1])
    enriched, status_ms = request(cli, env, "GET", route + VIEWS[2])
    assert latest["graph"]["@graph"] == records[:1]
    assert enriched["latest_command_execution"]["entry"] == (records[0] if records else None)
    replay_ms = []
    for body, in batches:
        first, elapsed = request(cli, env, "POST", route + "/actions", body)
        again, repeated = request(cli, env, "POST", route + "/actions", body)
        assert first == again and receipt_matches(first, json.loads(body))
        replay_ms.extend((elapsed, repeated))
    assert history(cli, env, route)[0] == records
    if fault is not None:
        report["tix_http_requests"] = fault("status")["requests"] - requests_at_start
    report.update(new_records=len(added), accepted_batches=counts, pending_at_exit=len(pending),
                  recovery_ms=recovery_ms, lost_responses=lost, recovered_original_receipt=recovered,
                  history_ms=history_ms, latest_ms=latest_ms, enriched_status_ms=status_ms, replay_ms=replay_ms)
    return session, records, report


def fixture_environment(root):
    env = {key: os.environ[key] for key in ("PATH", "HOME", "TERM", "LANG", "A5_CHROME") if key in os.environ}
    dirs = {key: str(root / name) for key, name in (
        ("XDG_CONFIG_HOME", "config"), ("XDG_STATE_HOME", "state"), ("XDG_CACHE_HOME", "cache"),
        ("XDG_DATA_HOME", "data"), ("CODEX_SQLITE_HOME", "codex-sqlite"), ("TMPDIR", "tmp"),
    )}
    for path in dirs.values():
        Path(path).mkdir(mode=0o700)
    proxy = "http://127.0.0.1:1"
    return env | dirs | {"HTTP_PROXY": proxy, "HTTPS_PROXY": proxy, "ALL_PROXY": proxy, "NO_PROXY": "127.0.0.1",
                         "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
                         "PYTHONDONTWRITEBYTECODE": "1", "TIXOLOGY_RECOVERY_BUDGET_MS": "0"}


def session_command(cli, *args):
    no_prompt = ["--no-prompt"] if sys.platform == "darwin" else []
    return [cli, "session", "run", *no_prompt, "--", *args]


def fixture(plugin, cli, server_binary, browser_test):
    relay = ServiceRelay()
    with tempfile.TemporaryDirectory(prefix="command-history-", dir="/tmp") as private, serving(relay.handler()) as (_, origin):
        root = Path(private).resolve()
        env = fixture_environment(root)
        env.update(TIXOLOGY_ORIGIN=origin, TIXOLOGY_PROJECT=PROJECT)
        workspace = root / "worker"
        workspace.mkdir()
        subprocess.run(["git", "init", "-q", workspace], env=env, check=True)
        # The native server must verify the signature against the relay's public origin.
        with native(root / "sqlite", executable=server_binary, environment=env, advertised_origin=origin) as address:
            relay.upstream = urlsplit(address).port
            operator, worker, viewer = [env | {"TIXOLOGY_SECRET_KEY": f"{key:064x}"} for key in (1, 2, 3)]
            keys = []
            for actor in (operator, worker, viewer):
                keys.append(subprocess.check_output(
                    session_command(cli, cli, "pubkey"), env=actor, cwd=workspace, text=True, timeout=10,
                ).strip())
            def seed(method, route, body):
                command = [cli, "request", method, route, "--json", "-"]
                subprocess.run(session_command(cli, *command), input=json.dumps(body), env=operator,
                               cwd=workspace, text=True, stdout=subprocess.DEVNULL, check=True, timeout=10)

            seed("POST", "/bootstrap", {"recipient": keys[0]})
            seed("POST", "/nodes", {"id": "visible", "path": "/task/visible/", "title": "Visible"})
            for task in (FIRST, SECOND, HIDDEN):
                path = f"/task/visible/{task}/" if task != HIDDEN else f"/task/{task}/"
                seed("POST", "/nodes", {"id": task, "path": path, "title": task,
                                        "document": {"description": ASSIGNMENT.get(task, task)}})
            for task in (FIRST, SECOND):
                seed("POST", "/grants", {"id": f"worker-{task}", "parent_id": "root-task",
                     "recipient": keys[1], "branch": f"/task/visible/{task}/", "actions": ["read", "claim"]})
            seed("POST", "/grants", {"id": "viewer", "parent_id": "root-task", "recipient": keys[2],
                 "branch": f"/task/visible/{FIRST}/", "actions": ["read"]})
            control = root / "relay-control.sock"
            # Keep the server-side fault in this process and share only a private,
            # fixed command channel with the worker's signing session.
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                listener.bind(str(control))
                listener.listen(1)
                process = subprocess.Popen(session_command(
                    cli, sys.executable, Path(__file__).resolve(), plugin, "_worker",
                    "--control", control, "--root", root,
                ), cwd=workspace, env=worker, stdout=subprocess.PIPE, text=True)
                try:
                    listener.settimeout(15)
                    connection, _ = listener.accept()
                    connection.settimeout(75)
                    with connection, connection.makefile("rwb") as channel:
                        while line := channel.readline():
                            operation = line.strip()
                            with relay.lock:
                                if operation == b"drop":
                                    relay.drop = True
                                elif operation == b"restore":
                                    relay.drop = False
                                else:
                                    assert operation == b"status"
                                state = {"requests": sum(relay.counts.values()),
                                         "lost": sum(n for _, n in relay.lost.values()),
                                         "recovered": bool(relay.lost) and relay.lost.keys() == relay.recovered}
                            channel.write(json.dumps(state).encode() + b"\n")
                            channel.flush()
                    output, _ = process.communicate(timeout=10)
                    assert process.returncode == 0, "the signed worker fixture failed"
                    report = json.loads(output)
                finally:
                    if process.poll() is None:
                        process.terminate()
                        process.wait(timeout=10)
            for view in VIEWS:
                for task, denied in ((FIRST, False), (SECOND, True)):
                    result = subprocess.run(session_command(cli, cli, "request", "GET", f"/tasks/{task}{view}"),
                                            cwd=workspace, env=viewer, capture_output=True, text=True, timeout=10)
                    if denied:
                        assert result.returncode and re.search(r"HTTP (403|404)\b", result.stderr)
                    else:
                        assert result.returncode == 0 and MARKER not in result.stdout
            report["ticket_isolation"]["sibling_reads_denied"] += len(VIEWS)
            report["setup_and_check_http_requests"] = sum(relay.counts.values()) - sum(
                row["tix_http_requests"] for row in report["modes"])
            if browser_test is not None:
                with relay.lock:
                    before_browser = sum(relay.counts.values())
                with subprocess.Popen(
                    [browser_test, "--exact", "dashboard::native_tests::dashboard_browser_signed_commands",
                     "--ignored", "--nocapture"], cwd=workspace, start_new_session=True,
                    env=env | {"TIX_QA_COMMAND_HISTORY_ORIGIN": origin},
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                ) as chrome:
                    try:
                        output, errors = chrome.communicate(timeout=45)
                    except BaseException:
                        kill_group(chrome, signal.SIGKILL)
                        raise
                assert chrome.returncode == 0, errors + output
                browser = next(json.loads(line) for line in output.splitlines() if line.startswith("{"))
                with relay.lock:
                    browser["tix_http_requests"] = sum(relay.counts.values()) - before_browser
                report["browser"] = browser
            report["versions"] = {
                "codex": subprocess.check_output(["codex", "--version"], env=env, text=True).strip(),
                "tix": subprocess.check_output([cli, "--version"], env=env, text=True).strip(),
                "agent_turn": json.loads((plugin / "plugin.json").read_text())["version"],
                "cli_sha256": hashlib.sha256(cli.read_bytes()).hexdigest(),
                "native_sha256": hashlib.sha256(server_binary.read_bytes()).hexdigest(),
            }
            print(json.dumps(report))


def fixture_worker(plugin, root, control):
    env = dict(os.environ)
    origin = urlsplit(env["TIXOLOGY_ORIGIN"])
    assert origin.scheme == "http" and origin.hostname == "127.0.0.1" and origin.port
    assert env["TIXOLOGY_PROJECT"] == PROJECT and "TIXOLOGY_SECRET_KEY" not in env
    assert control == root / "relay-control.sock"
    cli = env["TIXOLOGY_TURN_BINARY"]
    sys.path.insert(0, str(plugin / "scripts"))
    reports = []
    sessions = set()

    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.connect(str(control))
        with connection.makefile("rwb") as channel:
            def fault(operation):
                channel.write(operation.encode() + b"\n")
                channel.flush()
                return json.loads(channel.readline())

            def claim(ticket):
                path = root / f"{ticket}.json"
                result = json.loads(signed(cli, ["claim-next", "--lease-seconds", "900", "--turn-binding", path], env))
                assert result["task"]["id"] == ticket, f"expected {ticket}, claimed {result['task']['id']}"
                assert "token" not in result
                binding = json.loads(path.read_text())
                assert (binding["claim"], binding["generation"]) == (result["claim_id"], result["generation"])
                launch_env = env | {"TIXOLOGY_TURN_BINDING": str(path), "TIXOLOGY_PROFILE": "default"}
                assert signed(cli, ["pubkey"], launch_env).strip() == binding["signer"]
                return binding, launch_env

            def qualify(mode, launch_env):
                session, records, report = run(plugin, mode, root, launch_env, fault=fault)
                assert session not in sessions, "Codex resumed a previous session"
                sessions.add(session)
                reports.append(report)
                return records

            first, first_env = claim(FIRST)
            for mode in ("enabled", "disabled", "kill", "reconnect"):
                first_records = qualify(mode, first_env)

            assert not history(cli, env, f"/tasks/{SECOND}")[0]
            signed(cli, ["complete", FIRST], first_env)
            second, second_env = claim(SECOND)
            assert first["signer"] == second["signer"] and first["generation"] != second["generation"]
            second_records = qualify(SECOND, second_env)
            assert history(cli, env, f"/tasks/{FIRST}")[0] == first_records
            for key in ("event_id", "run_id"):
                assert {row[key] for row in first_records}.isdisjoint(row[key] for row in second_records)
            for view in VIEWS:
                signed(cli, ["request", "GET", f"/tasks/{HIDDEN}{view}"], second_env, denied=True)
    print(json.dumps({"modes": reports, "ticket_isolation": {
        "first_records_preserved": len(first_records), "second_records": len(second_records),
        "sibling_reads_denied": len(VIEWS),
    }}))


def terminate(_signum, _frame):
    raise SystemExit("command history qualification interrupted")


def main():
    if not __debug__:
        raise SystemExit("run command history qualification without Python optimization")
    signal.signal(signal.SIGTERM, terminate)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plugin", type=Path, help="verified agent-turn directory")
    parser.add_argument("mode", choices=("enabled", "disabled", "kill", "reconnect", "matrix", "_worker"))
    parser.add_argument("--loopback", action="store_true", help="start private SQLite and use synthetic signers")
    parser.add_argument("--cli", type=Path, help="local tix binary for --loopback")
    parser.add_argument("--native", type=Path, help="local tixology-native binary for --loopback")
    parser.add_argument("--browser-test", type=Path, help="CLI test binary with the signed Chrome fixture")
    parser.add_argument("--root", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--control", type=Path, help=argparse.SUPPRESS)
    options = parser.parse_args()
    plugin = options.plugin.resolve(strict=True)
    if options.mode == "_worker":
        assert options.root and options.control and not options.loopback
        fixture_worker(plugin, options.root, options.control)
    elif options.loopback:
        if options.mode != "matrix" or not options.cli or not options.native:
            parser.error("--loopback requires matrix, --cli and --native")
        browser_test = options.browser_test.resolve(strict=True) if options.browser_test else None
        fixture(plugin, options.cli.resolve(strict=True), options.native.resolve(strict=True), browser_test)
    else:
        if options.mode in ("reconnect", "matrix") or options.cli or options.native or options.browser_test:
            parser.error("reconnect and the two-ticket matrix require the private --loopback fixture")
        sys.path.insert(0, str(plugin / "scripts"))
        with tempfile.TemporaryDirectory(prefix="dev-command-history-") as private:
            root = Path(private).resolve()
            _, _, report = run(plugin, options.mode, root, dict(os.environ, XDG_STATE_HOME=private))
        print(json.dumps(report))


if __name__ == "__main__":
    main()
