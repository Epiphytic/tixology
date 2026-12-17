"""Qualify managed Codex startup and detached review on disposable loopback.

Run with python3 -B in a private Linux Secret Service session with loopback
only, or in an isolated macOS VM. Supply CLI and host builds from the pinned
revision. For workerd, supply a local Wrangler configuration for the built
Worker. The JSON result contains verification data from synthetic tasks.
"""

import argparse
from collections import Counter
from contextlib import ExitStack, closing, contextmanager
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler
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
import tarfile
import tempfile
import threading
import time
import tty
from urllib.parse import urlsplit

from codex_startup_receipt import exchange, fixture_app_server, verify_worker_hooks
from detached_recovery_upgrade import extract_snapshot
from dev_command_history import fixture_environment, kill_group, provider, serving, session_command
from execution_brief import verify_envelope
from intake import session_id, session_receipt, startup_marker
from lease_heartbeat import exit_receipt
from macos_keychain import fixture_keychain, require_isolated_vm
from run import native, worker


PROJECT = "b2-managed-fixture"
TASK = "/tasks/b2"
REVIEW = TASK + "/detached-review"
QUEUE = "/tasks/detached-review/queue"
ASSIGNMENTS = {"b2": "B2 scoped assignment 2c21a7", "sibling": "B2 excluded assignment e634fc"}
EVIDENCE = "Verified the synthetic artifact."
REF = "refs/tixology/handoff/checkpoint"
MODES = ("preflight", "disabled", "intake", "startup", "prearm", "release", "postcommit")
PREFLIGHT = ("preflight", "disabled")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def load(path):
    return json.loads(path.read_bytes())


def exact(actual, expected, label):
    mismatches = [key for key, value in expected.items() if key not in actual or actual[key] != value]
    assert not mismatches, f"{label}: {', '.join(mismatches)}"


def startup_witness(binding_file, context, thread, status, effective):
    marker = startup_marker(context)
    assert marker.is_file() and marker.stat().st_mode & 0o077 == 0, "missing private startup marker"
    binding = load(binding_file)
    snapshot = load(context)
    scope = {key: binding[key] for key in ("project", "ticket", "claim")}
    match_claim(binding, status)
    exact(effective, {"revision": snapshot["revision"]}, "signed effective revision")
    assert effective["task"]["id"] == snapshot["task"]["id"] == binding["ticket"]
    expected = {"host": "codex", "session": thread, "binding": scope}
    if "execution_brief" in snapshot:
        pin = {"generation": binding["generation"], "revision": effective["revision"]}
        wire = verify_envelope(snapshot["execution_brief"], project=binding["project"],
                               ticket=binding["ticket"], **pin)
        context_digest = digest(wire)
        expected["execution_brief"] = pin
    else:
        context_digest = digest(json.dumps([snapshot["context"], snapshot["intake"]], sort_keys=True).encode())
    receipt = session_receipt(binding_file)
    assert receipt.is_file() and receipt.stat().st_mode & 0o077 == 0, "missing private session receipt"
    assert session_id(thread), "missing fresh Codex thread"
    exact(load(receipt), dict(expected, digest=context_digest),
          "session receipt differs from the current signed claim or startup context")
    return {"session": thread, "digest": context_digest, "claim": binding["claim"],
            "generation": binding["generation"], "revision": effective["revision"]}


def match_claim(binding, status):
    exact(status, {"status": "claimed", "claimant": binding["signer"],
                   "generation": binding["generation"]}, "signed claim changed")


def failure_witness(mode, binding, status, queue, releases):
    assert not releases, "unexpected detached release"
    assert not queue, "unexpected review queue entry"
    if mode in PREFLIGHT:
        assert binding is None and status["status"] == "open", "preflight consumed a claim"
    else:
        match_claim(binding, status)
    return mode


def run(command, env, cwd, *, data=None, timeout=25, expected=None):
    result = subprocess.run(command, env=env, cwd=cwd, input=data, text=True,
                            capture_output=True, timeout=timeout)
    if expected is None:
        assert result.returncode == 0, result.stderr
        return result.stdout
    assert result.returncode == 1 and re.search(rf"HTTP (?:{expected})\b", result.stderr), result.stderr


class Role:
    def __init__(self, cli, env, cwd, profile, *, fixture_key=None):
        self.cli, self.env, self.cwd = cli, env | {"TIXOLOGY_PROFILE": profile}, cwd
        action = "import" if fixture_key else "generate"
        self.key = run([cli, "key", action], self.env, cwd, data=fixture_key).strip()
        assert self.command("pubkey").strip() == self.key
        assert re.fullmatch(r"[0-9a-f]{64}", self.key)

    def command(self, *args, data=None, expected=None):
        return run(session_command(self.cli, self.cli, *args), self.env, self.cwd,
                   data=data, expected=expected)

    def request(self, method, route, body=None, *, expected=None):
        args = ["request", method, route]
        if body is not None:
            args += ["--json", "-"]
        result = self.command(*args, data=json.dumps(body) if body is not None else None, expected=expected)
        return json.loads(result) if expected is None else None


class Wire:
    """Witness selected local responses without saving a bearer token or signed headers."""

    def __init__(self):
        self.upstream = None
        self.counts = Counter()
        self.claims = {}
        self.acquisitions = 0
        self.releases = []
        self.intent = None
        self.turns = {}
        self.deny_intake = False
        self.pause_release = False
        self.committed = threading.Event()
        self.continue_release = threading.Event()
        self.lock = threading.Lock()

    def handler(self):
        wire = self
        prefix = f"/projects/{PROJECT}"

        class Relay(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def forward(self):
                if not self.path.startswith(prefix + "/") or wire.upstream is None:
                    self.send_error(403)
                    return
                route = self.path[len(prefix):].split("?")[0]
                method = self.command
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                pause = False
                with wire.lock:
                    wire.counts[method, route] += 1
                if wire.deny_intake and method == "GET" and route == "/tasks/intake-capabilities":
                    # Select the supported fallback so the launcher must read required intake.
                    status, content_type, data = 404, "application/json", b'{"error":"route not found"}'
                elif wire.deny_intake and method == "GET" and route == TASK + "/intake":
                    status, content_type, data = 404, "application/json", b'{"error":"required fixture intake unavailable"}'
                else:
                    with closing(http.client.HTTPConnection("127.0.0.1", wire.upstream, timeout=10)) as upstream:
                        upstream.request(method, self.path, body, dict(self.headers))
                        reply = upstream.getresponse()
                        status, data = reply.status, reply.read()
                        content_type = reply.getheader("Content-Type", "application/json")
                if method == "POST" and 200 <= status < 300:
                    with wire.lock:
                        if route == "/tasks/claim-next" and status == 200:
                            claim = json.loads(data)
                            if claim and claim.get("task", {}).get("id") == "b2":
                                wire.acquisitions += 1
                                wire.claims[claim["generation"]] = {
                                    key: claim[key] for key in ("generation", "claim_id", "revision")
                                }
                        elif route == TASK + "/turn":
                            turn = json.loads(body)
                            wire.turns[turn["turn_id"]] = (turn.get("state"), turn.get("claim"))
                        elif route == REVIEW + "/submit":
                            receipt = json.loads(data)
                            intent = json.loads(body)
                            intent.pop("token", None)
                            wire.intent = intent
                            wire.releases.append((digest(json.dumps(intent, sort_keys=True).encode()), receipt))
                            pause = wire.pause_release and not wire.committed.is_set()
                            if pause:
                                wire.committed.set()
                if pause:
                    wire.continue_release.wait(15)
                    self.close_connection = True
                    return
                try:
                    self.send_response(status)
                    self.send_header("Content-Type", content_type)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            do_GET = do_POST = do_PATCH = forward

        return Relay


def private_dir(path):
    path.mkdir(mode=0o700)
    return path


def git(env, cwd, *args):
    return run(["git", *args], env, cwd).strip()


def repository(root, env):
    checkout = private_dir(root / "work")
    git(env, checkout, "init", "-q", "-b", "main", "--template=")
    git(env, checkout, "config", "user.name", "B2 fixture")
    git(env, checkout, "config", "user.email", "b2@example.invalid")
    tracked = checkout / "artifact.txt"
    tracked.write_text("Base artifact.\n")
    git(env, checkout, "add", "artifact.txt")
    git(env, checkout, "commit", "-qm", "base")
    base = git(env, checkout, "rev-parse", "HEAD")
    git(env, checkout, "switch", "-qc", "review")
    tracked.write_text("Reviewed artifact.\n")
    git(env, checkout, "commit", "-qam", "fixture artifact")
    return checkout, base, git(env, checkout, "rev-parse", "HEAD")


def local_revision():
    """Pin both local drivers to the checkout that supplies the hook verifier."""
    if any(key.startswith("GIT_") for key in os.environ):
        raise ValueError("clear inherited Git overrides before selecting the local plugin")
    source = Path(__file__).resolve().parents[1]
    flags = ("--no-replace-objects", "--no-optional-locks", "-c", "core.fsmonitor=false")
    revision = git(None, source, *flags, "rev-parse", "--verify", "HEAD^{commit}")
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("expected a full Git commit ID")
    if git(None, source, *flags, "status", "--porcelain", "--untracked-files=all", "--",
           ".agents/plugins", "integrations/agent-turn"):
        raise ValueError("local qualification requires a clean marketplace and plugin")
    return revision


def install(root, env, cwd, codex, *, revision):
    snapshot = root / "market"
    if hasattr(tarfile, "data_filter"):
        extract_snapshot(snapshot, revision=revision)
    else:
        # Python 3.11 without the tarfile backport. Extract only the pinned
        # repository's reviewed marketplace and plugin through Git and tar.
        snapshot.mkdir()
        source = Path(__file__).resolve().parents[1]
        bundle = subprocess.check_output(
            ["git", "--no-replace-objects", "archive", revision, ".agents/plugins", "integrations/agent-turn"],
            cwd=source, env=env, timeout=10,
        )
        subprocess.run(["tar", "-xf", "-"], input=bundle, cwd=snapshot, env=env, check=True, timeout=10)
    run([codex, "plugin", "marketplace", "add", snapshot], env, cwd)
    installed = Path(json.loads(run([codex, "plugin", "add", "agent-turn@tixology", "--json"],
                                    env, cwd))["installedPath"]).resolve()
    installed.relative_to(Path(env["CODEX_HOME"]))
    run(["diff", "-qr", "-x", "__pycache__", snapshot / "integrations/agent-turn", installed], env, cwd)
    return installed


def trust_installation(codex, env, cwd, plugin):
    # Use the same checked hash and config/batchWrite flow as Codex's hook review.
    config = Path(env["CODEX_HOME"]) / "config.toml"
    with fixture_app_server([codex, "app-server"], cwd, env) as process:
        [entry] = exchange(process, "hooks/list", {"cwds": [str(cwd)]}, 1)["data"]
        assert not entry["errors"] and entry["hooks"], "no installed hooks to trust"
        expected_source = plugin / "hooks/hooks.json"
        state = {}
        for hook in entry["hooks"]:
            assert hook["source"] == "plugin" and hook["pluginId"] == "agent-turn@tixology"
            assert Path(hook["sourcePath"]).resolve() == expected_source
            assert hook["enabled"] and hook["trustStatus"] == "untrusted"
            assert re.fullmatch(r"sha256:[0-9a-f]{64}(?:/sha256:[0-9a-f]{64})?", hook["currentHash"])
            state[hook["key"]] = {"trusted_hash": hook["currentHash"]}
        response = exchange(process, "config/batchWrite", {
            "edits": [{"keyPath": "hooks.state", "value": state, "mergeStrategy": "upsert"}],
            "filePath": str(config), "reloadUserConfig": True,
        }, 2)
        assert Path(response["filePath"]).resolve() == config
    with fixture_app_server([codex, "app-server"], cwd, env) as process:
        verify_worker_hooks(process, cwd)
        [entry] = exchange(process, "hooks/list", {"cwds": [str(cwd)]}, 4)["data"]
        assert {Path(hook["sourcePath"]).resolve() for hook in entry["hooks"]} == {expected_source}
    return len(state)


def seed(cli, env, checkout, review_cwd, profile_prefix):
    issuer = Role(cli, env, checkout, profile_prefix + "-issuer", fixture_key=f"{1:064x}\n")
    roles = {name: Role(cli, env, review_cwd, profile_prefix + "-" + name)
             for name in ("worker", "reviewer", "writer", "other-reviewer")}
    issuer.request("POST", "/bootstrap", {"recipient": issuer.key})
    for task, marker in ASSIGNMENTS.items():
        issuer.request("POST", "/nodes", {"id": task, "path": f"/task/{task}/", "title": marker})
    access = {"worker": "claim", "reviewer": "approve", "writer": "write", "other-reviewer": "approve"}
    expires = int(time.time()) + 600
    for name, role in roles.items():
        spec = {"id": name, "parent_id": "root-task", "recipient": role.key, "branch": "/task/b2/",
                "actions": ["read", access[name]], "delegable": False, "expires_at": expires}
        grant = issuer.request("POST", "/grants?replay=exact", spec)
        assert set(grant["actions"]) == set(spec["actions"])
        exact(grant, {key: value for key, value in spec.items() if key != "actions"}
              | {"issuer": issuer.key, "tree": "task", "revoked_at": None, "depth": 2}, "scoped grant receipt")
        role.request("GET", "/tasks/sibling/status", expected="403|404")
    return issuer, roles


def retire(issuer, roles):
    for name, role in roles.items():
        receipt = issuer.request("POST", f"/grants/{name}/revoke", {})
        assert receipt["id"] == name and type(receipt["revoked_at"]) is int
        role.request("GET", TASK + "/status", expected="403|404")
    return len(roles)


def host_exec(launcher, loop, signer, tap, provider_origin, mode):
    """Run within the disposable worker broker and authorize its exact Unix socket."""
    env = os.environ
    assert "TIXOLOGY_SECRET_KEY" not in env and "TIXOLOGY_TURN_BINDING" not in env
    signer_socket = json.dumps(env["TIXOLOGY_SESSION_SOCKET"])
    if sys.platform == "linux":
        # Linux Codex 0.175.0 cannot allow a single AF_UNIX path in proxy mode.
        # This bounded sandbox uses the fixture's loopback-only network namespace.
        assert {name for _, name in socket.if_nameindex()} == {"lo"}
        permissions = ["--sandbox", "workspace-write", "-c", "sandbox_workspace_write.network_access=true"]
    else:
        permissions = [
            "--enable", "network_proxy",
            "-c", 'default_permissions="fixture"',
            "-c", 'permissions.fixture.extends=":workspace"',
            "-c", "permissions.fixture.network.enabled=true",
            "-c", 'permissions.fixture.network.mode="full"',
            "-c", "permissions.fixture.network.enable_socks5=false",
            "-c", "permissions.fixture.network.dangerously_allow_all_unix_sockets=false",
            "-c", f'permissions.fixture.network.unix_sockets={{{signer_socket}="allow"}}',
        ]
    disabled = ["--disable", "plugins"] if mode == "disabled" else []
    host = [
        tap, "exec", "--ephemeral", "--json", "--color", "never", "--ignore-rules",
        "--disable", "apps", "--disable", "shell_snapshot", *disabled, *permissions,
        "-c", 'approval_policy="never"', "-c", 'model_provider="fixture"', "-c", 'model="gpt-5.4"',
        "-c", 'model_providers.fixture.name="fixture"',
        "-c", f'model_providers.fixture.base_url={json.dumps(provider_origin + "/v1")}',
        "-c", 'model_providers.fixture.wire_api="responses"',
        "-c", "model_providers.fixture.request_max_retries=0",
        "-c", "model_providers.fixture.stream_max_retries=0",
        "-c", "analytics.enabled=false", "-c", "feedback.enabled=false",
        "-c", "check_for_update_on_startup=false", "Run the assigned local B2 fixture.",
    ]
    args = [sys.executable, launcher, "--loop", loop, "--max-tickets", "1",
            "--expected-signer", signer, "--", *host]
    os.execv(sys.executable, args)


def tap_host(root, codex, mode, pid_file):
    tap = private_dir(root / "bin") / "codex"
    # Remove the required startup input only at exec, after both preflights.
    lose_context = "  unset TIXOLOGY_CLAIM_CONTEXT\n" if mode == "startup" else ""
    tap.write_text("#!/bin/sh\n"
                   'if [ "$1" = exec ]; then\n'
                   '  test -t 0 || exit 92\n'
                   f'  printf "%s\\n" "$$" > {shlex.quote(str(pid_file))}\n'
                   + lose_context + "fi\n" + f'exec {shlex.quote(str(codex))} "$@"\n')
    tap.chmod(0o700)
    return tap


@contextmanager
def on_pty(args, env, cwd, root):
    master, slave = pty.openpty()
    try:
        tty.setraw(slave)
        with (root / "stdout").open("wb") as stdout, (root / "stderr").open("wb") as stderr:
            with subprocess.Popen(args, env=env, cwd=cwd, stdin=slave, stdout=stdout, stderr=stderr,
                                  start_new_session=True) as process:
                try:
                    yield process
                finally:
                    if process.poll() is None:
                        kill_group(process, signal.SIGTERM)
                        try:
                            process.wait(timeout=4)
                        except subprocess.TimeoutExpired:
                            kill_group(process, signal.SIGKILL)
                            process.wait(timeout=4)
    finally:
        os.close(slave)
        os.close(master)


def host_events(path):
    events = []
    for line in path.read_bytes().splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if isinstance(event, dict):
            events.append(event)
    return events


def threads(path):
    return [event["thread_id"] for event in host_events(path) if event.get("type") == "thread.started"]


def until(test, limit=8):
    deadline = time.monotonic() + limit
    while time.monotonic() < deadline:
        if result := test():
            return result
        time.sleep(0.025)
    raise AssertionError("fixture rendezvous timed out")


def claim_path(loop):
    paths = list(loop.glob("claim-*/binding.json"))
    assert len(paths) == 1, "expected exactly one managed binding"
    return paths[0]


def host_case(root, plugin, codex, worker_role, writer, checkout, head, wire, mode):
    loop = private_dir(root / "loop")
    archive = private_dir(root / "checkpoints")
    pid = root / "host.pid"
    tap = tap_host(root, codex, mode, pid)
    startup_checked = threading.Event()
    wire.pause_release = mode == "postcommit"
    provider_stalled = threading.Event() if mode == "prearm" else None
    provider_continue = threading.Event()
    errors = []
    observations = {}
    commands = [
        f'test "$(git rev-parse HEAD)" = {head} && "$TIXOLOGY_TURN_BINARY" status b2 >/dev/null && '
        f'python3 "$TIXOLOGY_TURN_HOOK" prepare-review-handoff {head} {shlex.quote(EVIDENCE)}',
    ]
    if mode not in ("release", "prearm", "postcommit"):
        commands = []
    base = provider(commands, provider_stalled, provider_continue,
                    "b2" if mode != "startup" else "unassigned", ASSIGNMENTS)

    class Responses(base):
        def do_POST(self):
            if self.calls == 0 and mode in ("release", "prearm", "postcommit"):
                try:
                    binding = claim_path(loop)
                    [thread] = until(lambda: threads(root / "stdout"))
                    observations.update(startup_witness(
                        binding, binding.with_name("context.json"), thread,
                        writer.request("GET", TASK + "/status"),
                        writer.request("GET", TASK + "/revision/effective"),
                    ))
                    exact(wire.claims[observations["generation"]],
                          {"claim_id": observations["claim"], "revision": observations["revision"]},
                          "signed acquisition differs from startup witness")
                except Exception as error:
                    errors.append(error)
                    self.send_error(422)
                    return
                finally:
                    startup_checked.set()
            super().do_POST()

    env = worker_role.env | {"TIXOLOGY_HANDOFF_CHECKPOINTS": str(archive),
                             "TIXOLOGY_DEBUG_COMMAND_HISTORY": "1"}
    start = time.monotonic()
    with serving(Responses) as (_, provider_origin):
        args = session_command(worker_role.cli, sys.executable, Path(__file__).resolve(),
                               "_launch", plugin / "scripts/agent-launch.py", loop, worker_role.key,
                               tap, provider_origin, mode)
        with on_pty(args, env, checkout, root) as process:
            try:
                if mode == "prearm":
                    assert provider_stalled.wait(20), (root / "stderr").read_text()
                    assert startup_checked.is_set() and not errors, errors
                    binding = claim_path(loop)
                    with closing(sqlite3.connect(binding.with_suffix(".json.sqlite3"))) as db:
                        staged = db.execute("SELECT payload, armed FROM handoff").fetchone()
                    assert staged is not None, "Codex did not stage a handoff before interruption"
                    payload, armed = staged
                    assert armed == 0
                    observations["unarmed_operation"] = json.loads(payload)["operation_id"]
                    observations["unarmed_request_sha256"] = digest(payload.encode())
                    os.kill(int(pid.read_text()), signal.SIGKILL)
                elif mode == "postcommit":
                    assert wire.committed.wait(30), (root / "stderr").read_text()
                    [(intent_digest, committed)] = wire.releases
                    journal = roles_receipt(worker_role, committed)
                    assert journal == committed, "signed release missing before crash"
                    assert writer.request("GET", TASK + "/status")["status"] == "awaiting_review"
                    retained = claim_path(loop)
                    with closing(sqlite3.connect(retained.with_suffix(".json.sqlite3"))) as db:
                        assert db.execute("SELECT armed FROM handoff").fetchall() == [(1,)]
                    kill_group(process, signal.SIGKILL)
                    observations["interrupted_release"] = {
                        "operation": committed["operation_id"], "request_sha256": intent_digest,
                    }
                code = process.wait(timeout=40)
            finally:
                provider_continue.set()
                wire.continue_release.set()
        if mode == "postcommit":
            replacement = private_dir(root / "replacement")
            recovery_start = time.monotonic()
            with on_pty(args, env, checkout, replacement) as process:
                until(lambda: not retained.exists() or process.poll() is not None, limit=20)
                assert not retained.exists() and len(wire.releases) == 2, (replacement / "stderr").read_text()
                assert all(row == (intent_digest, committed) for row in wire.releases)
                assert process.poll() is None, "replacement should be waiting on an idle lane"
                assert roles_receipt(worker_role, committed) == committed
                assert not threads(replacement / "stdout")
                observations["recovery_ms"] = round((time.monotonic() - recovery_start) * 1000)
            observations["replacement_replayed"] = True
    assert not errors, errors
    result = {"provider_calls": Responses.calls, "elapsed_ms": round((time.monotonic() - start) * 1000),
              "exit": code, "pty": pid.is_file(), **observations}
    errors = [event.get("message", event.get("error", {})) for event in host_events(root / "stdout")
              if event.get("type") in ("error", "turn.failed")]
    return result, loop, archive, (root / "stderr").read_text() + (json.dumps(errors) if errors else "")


def roles_receipt(role, receipt):
    return role.request("GET", f"{REVIEW}/receipts/{receipt['operation_id']}")


def activity_witness(root, report, role):
    [file] = (root / "state/tixology/action-outbox").glob("*.sqlite3")
    with closing(sqlite3.connect(file.as_uri() + "?mode=ro", uri=True)) as db:
        [run_row] = db.execute("SELECT id, signer, project, task, registration_error FROM runs").fetchall()
        run_id, signer, project, task, error = run_row
        assert (signer, project, task, error) == (role.key, PROJECT, "b2", None)
        rows = db.execute("SELECT kind, delivery, body FROM queue WHERE run=? ORDER BY sequence", (run_id,)).fetchall()
    assert rows and all(delivery == "accepted" for _, delivery, _ in rows)
    batches = [(kind, json.loads(body)) for kind, _, body in rows]
    [registration] = [body for kind, body in batches if kind == "registration"]
    exact(registration, {"run_id": run_id, "generation": report["generation"], "task": "b2"},
          "activity run enrollment changed")
    assert all(body["run_id"] == run_id for _, body in batches)
    events = [event for _, body in batches for event in body.get("events", [])]
    [command] = [event for event in events if event["type"] == "command_execution"]
    records = role.request("GET", TASK + "/command-executions")["graph"]["@graph"]
    [record] = records
    exact(record, {"event_id": command["event_id"], "run_id": run_id,
                   "generation": report["generation"], "exit_code": 0}, "signed command activity")
    assert sum(event["type"] == "run_end" for event in events) == 1
    return {"activity_run": run_id, "accepted_batches": dict(Counter(kind for kind, _, _ in rows)),
            "activity_events": len(events), "coverage_gap_reasons": dict(Counter(
                event["payload"]["reason"] for event in events if event["type"] == "coverage_gap"))}


def verify_failed(mode, report, loop, stderr, roles, wire):
    expected = {**dict.fromkeys(PREFLIGHT, "Codex worker hooks are unavailable"),
                "startup": "intake startup hook did not run", "prearm": "agent host failed",
                "intake": "signed intake read failed; no agent host was started"}
    assert report["exit"] != 0 and expected[mode] in stderr, f"{mode}: {stderr}"
    binding = None
    if mode not in PREFLIGHT:
        retained = claim_path(loop)
        binding = load(retained)
        assert retained.is_file()
        if mode == "startup":
            assert not session_receipt(retained).exists()
            assert not startup_marker(retained.with_name("context.json")).exists()
        if mode in ("startup", "prearm"):
            exited = load(exit_receipt(retained))
            exact(exited, {"state": "review_required", "exit_status": 0 if mode == "startup" else 137},
                  "retained host exit receipt")
            exact(exited["binding"], {key: binding[key] for key in ("claim", "generation", "signer")},
                  "retained exit receipt changed generation")
            report["host_exit_status"] = exited["exit_status"]
        report.update({key: binding[key] for key in ("claim", "generation")})
    assert report["provider_calls"] == {"preflight": 0, "disabled": 0, "intake": 0, "startup": 1, "prearm": 2}[mode]
    assert wire.acquisitions == (0 if mode in PREFLIGHT else 1)
    worker_role, reviewer = roles["worker"], roles["reviewer"]
    effect = worker_role.request("GET", REVIEW)
    assert effect["state"] is None
    if operation := report.get("unarmed_operation"):
        worker_role.request("GET", f"{REVIEW}/receipts/{operation}", expected="404")
    report["outcome"] = failure_witness(mode, binding, worker_role.request("GET", TASK + "/status"),
                                         reviewer.request("GET", QUEUE)["reviews"], wire.releases)
    report["submissions"] = wire.counts["POST", REVIEW + "/submit"]
    assert report["submissions"] == 0
    return report


def verify_review(report, archive, base, head, roles, wire):
    worker_role, reviewer, writer, outsider = (roles[name] for name in
                                                ("worker", "reviewer", "writer", "other-reviewer"))
    request_digest, released = wire.releases[0]
    operation = released["operation_id"]
    target = {"task_id": "b2", "claim_id": report["claim"], "generation": report["generation"],
              "revision": report["revision"], "artifact_head": head, "owner": worker_role.key}
    exact(released, target | {"state": "awaiting_review", "released": True}, "signed release")
    assert roles_receipt(worker_role, released) == released
    assert worker_role.request("POST", REVIEW + "/submit", wire.intent) == released
    assert wire.releases[-1] == (request_digest, released)
    stale = wire.intent | {"generation": "0" * 64, "operation_id": "stale-generation"}
    worker_role.request("POST", REVIEW + "/submit", stale, expected="409")
    worker_role.request("GET", f"{REVIEW}/receipts/{stale['operation_id']}", expected="404")
    assert worker_role.request("GET", TASK + "/status")["status"] == "awaiting_review"
    assert worker_role.request("GET", QUEUE)["reviews"] == []
    [queued] = reviewer.request("GET", QUEUE)["reviews"]
    exact(queued, target | {"handoff_operation_id": operation}, "independent review queue")
    exact(reviewer.request("GET", REVIEW), target | {"handoff_operation_id": operation},
          "independent signed detached read")
    reviewer.request("GET", f"{REVIEW}/receipts/{operation}", expected="404")
    bundle = archive / "b2" / report["generation"] / f"{head}.bundle"
    bundle_digest = digest(bundle.read_bytes())
    assert bundle_digest in released["evidence"]
    checkout = reviewer.cwd
    env = {key: value for key, value in reviewer.env.items()
           if not key.startswith("TIXOLOGY_") and key != "DBUS_SESSION_BUS_ADDRESS"}
    git(env, checkout, "init", "-qb", "main", "--template=")
    git(env, checkout, "fetch", "--quiet", bundle, f"{REF}:refs/heads/review")
    assert git(env, checkout, "rev-parse", "review") == head
    assert git(env, checkout, "rev-parse", "review^") == base
    assert git(env, checkout, "diff", "--name-only", base, head) == "artifact.txt"
    assert git(env, checkout, "show", f"{head}:artifact.txt") == "Reviewed artifact."
    acquire = {"handoff_operation_id": operation, "operation_id": "fixture-acquire", "lease_seconds": 120}
    worker_role.request("POST", REVIEW + "/acquire", acquire, expected="403")
    acquired = reviewer.request("POST", REVIEW + "/acquire", acquire)
    exact(acquired, target | {"state": "reviewing", "reviewer": reviewer.key}, "review lease")
    assert re.fullmatch(r"[0-9a-f]{64}", acquired["review_generation"])
    assert reviewer.request("POST", REVIEW + "/acquire", acquire) == acquired
    assert reviewer.request("GET", f"{REVIEW}/receipts/{acquire['operation_id']}") == acquired
    decision = {"handoff_operation_id": operation, "operation_id": "fixture-decision",
                "review_generation": acquired["review_generation"], "decision": "accepted",
                "evidence": f"Verified checkout digest {bundle_digest}."}
    outsider.request("POST", REVIEW + "/decision", decision, expected="409")
    reviewer.request("POST", REVIEW + "/decision", decision | {"review_generation": "0" * 64}, expected="409")
    accepted = reviewer.request("POST", REVIEW + "/decision", decision)
    assert reviewer.request("POST", REVIEW + "/decision", decision) == accepted
    exact(accepted, target | {"state": "accepted", "reviewer": reviewer.key,
                              "review_generation": acquired["review_generation"]}, "signed decision")
    assert reviewer.request("GET", f"{REVIEW}/receipts/{decision['operation_id']}") == accepted
    git(env, checkout, "switch", "--quiet", "--detach", base)
    git(env, checkout, "-c", "user.name=B2 fixture", "-c", "user.email=b2@example.invalid",
        "merge", "--quiet", "--no-ff", "--no-edit", head)
    merge = git(env, checkout, "rev-parse", "HEAD")
    assert git(env, checkout, "rev-parse", "HEAD^2") == head
    close = {"handoff_operation_id": operation, "operation_id": "fixture-closeout",
             "artifact_head": head, "merge_commit": merge, "evidence": "Verified the integrated fixture."}
    reviewer.request("POST", REVIEW + "/closeout", close, expected="403")
    completed = writer.request("POST", REVIEW + "/closeout", close)
    assert writer.request("POST", REVIEW + "/closeout", close) == completed
    exact(completed, target | {"state": "completed", "merge_commit": merge}, "signed closeout")
    assert writer.request("GET", f"{REVIEW}/receipts/{close['operation_id']}") == completed
    effective = worker_role.request("GET", TASK + "/revision/effective")
    exact(effective["completion"], {"generation": report["generation"], "owner": worker_role.key},
          "completion changed the owner or generation")
    assert effective["revision"] == report["revision"]
    assert worker_role.request("GET", TASK + "/status")["status"] == "completed"
    assert reviewer.request("GET", QUEUE)["reviews"] == []
    assert worker_role.request("GET", "/tasks/ready") == []
    assert writer.request("GET", QUEUE)["reviews"] == []
    assert worker_role.request("POST", "/tasks/claim-next", {"lease_seconds": 120}) is None
    assert len(wire.claims) == wire.acquisitions == 1
    return {"acquisitions": wire.acquisitions, "release_effects": len({row["operation_id"] for _, row in wire.releases}),
            "terminal": completed["state"], "idle": True, "operations": [operation, *(
                payload["operation_id"] for payload in (acquire, decision, close))],
            "checkpoint_sha256": bundle_digest, "merge_commit": merge, "artifact_head": head,
            "release_request_sha256": request_digest, "release_receipt_sha256": digest(
                json.dumps(released, sort_keys=True).encode()), "release_attempts": len(wire.releases),
            "review_generation": acquired["review_generation"],
            "receipt_sha256": {name: digest(json.dumps(value, sort_keys=True).encode())
                               for name, value in (("acquire", acquired), ("decision", accepted), ("closeout", completed))}}


def qualify(cli, executable=None, worker_config=None, *, modes=MODES):
    assert __debug__, "run without Python optimization"
    if sys.platform == "darwin":
        require_isolated_vm()
    elif (sys.platform != "linux" or os.environ.get("TIX_QA_PRIVATE_SESSION") != "1"
          or not os.environ.get("DBUS_SESSION_BUS_ADDRESS")):
        raise RuntimeError("Start a disposable Linux Secret Service session for the managed fixture.")
    if sys.platform == "linux" and {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise RuntimeError("Run the Linux fixture in a network namespace with loopback only.")
    codex = shutil.which("codex")
    assert codex, "install Codex to run the managed fixture"
    cli = cli.resolve(strict=True)
    revision = local_revision()
    version = None
    cases = {}
    for mode in modes:
        with ExitStack() as cleanup:
            root = Path(cleanup.enter_context(tempfile.TemporaryDirectory(prefix="b2-", dir="/tmp"))).resolve()
            env = fixture_environment(root) | {
                "HOME": str(private_dir(root / "home")), "CODEX_HOME": str(private_dir(root / "codex")),
            }
            env.pop("TIXOLOGY_RECOVERY_BUDGET_MS")
            if sys.platform == "darwin":
                env.update(cleanup.enter_context(fixture_keychain(root)))
            else:
                env["DBUS_SESSION_BUS_ADDRESS"] = os.environ["DBUS_SESSION_BUS_ADDRESS"]
                env["XDG_RUNTIME_DIR"] = os.environ["XDG_RUNTIME_DIR"]
            version = run([codex, "--version"], env, root).strip()
            checkout, base, head = repository(root, env)
            review_cwd = private_dir(root / "review")
            plugin = install(root, env, checkout, codex, revision=revision)
            trusted_hooks = trust_installation(codex, env, checkout, plugin) if mode != "preflight" else 0
            wire = Wire()
            wire.deny_intake = mode == "intake"
            with serving(wire.handler()) as (_, origin):
                env.update(TIXOLOGY_ORIGIN=origin, TIXOLOGY_PROJECT=PROJECT)
                directory = private_dir(root / "service")
                backend = (native(directory, executable=executable, environment=env, advertised_origin=origin)
                           if executable else worker(directory, config=worker_config, advertised_origin=origin))
                with backend as upstream:
                    wire.upstream = urlsplit(upstream).port
                    issuer, roles = seed(cli, env, checkout, review_cwd, root.name)
                    report, loop, archive, stderr = host_case(
                        root, plugin, codex, roles["worker"], roles["writer"], checkout, head, wire, mode)
                    if mode in ("release", "postcommit"):
                        assert report["exit"] == (0 if mode == "release" else -signal.SIGKILL) and report["pty"], stderr
                        assert list(wire.turns.values()) == [(None, report["claim"])], (
                            f"expected one informational Stop effect, observed {list(wire.turns.values())}")
                        [turn_id] = wire.turns
                        [turn] = roles["worker"].request("GET", TASK + "/turns")["updates"]
                        exact(turn, {"turn_id": turn_id, "state": None, "claim_id": report["claim"],
                                     "owner": roles["worker"].key}, "signed informational Stop")
                        report["informational_stop_effects"] = 1
                        report.update(activity_witness(root, report, roles["worker"]))
                        assert not list(loop.glob("claim-*/binding.json")), "managed worker retained the released claim"
                        report.update(verify_review(report, archive, base, head, roles, wire))
                    else:
                        verify_failed(mode, report, loop, stderr, roles, wire)
                    revoked = retire(issuer, roles)
                    cases[mode] = report | {"trusted_hooks": trusted_hooks, "scope_denials": len(roles),
                                            "revoked_grants": revoked, "local_http_requests": sum(wire.counts.values())}
    return {"revision": revision, "codex": version, "host": "native" if executable else "workerd", "cases": cases}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", required=True, type=Path)
    backend = parser.add_mutually_exclusive_group(required=True)
    backend.add_argument("--native", type=Path)
    backend.add_argument("--worker-config", type=Path)
    parser.add_argument("--case", action="append", choices=MODES)
    options = parser.parse_args()
    optional = {"modes": options.case} if options.case else {}
    print(json.dumps(qualify(options.cli, options.native, options.worker_config, **optional), sort_keys=True))


if __name__ == "__main__":
    if sys.argv[1:2] == ["_launch"]:
        host_exec(*sys.argv[2:])
    else:
        main()
