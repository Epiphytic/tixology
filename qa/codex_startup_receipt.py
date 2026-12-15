"""Test trusted Codex worker hooks with an isolated local Responses provider."""

from contextlib import chdir, closing, contextmanager
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading

from agent_turn import PLUGIN

sys.path.insert(0, str(PLUGIN / "scripts"))
import assignment
from process_identity import process_start
from codex_preflight import SigningPreflightBlocked, exchange, probe_command, verify_worker_hooks
from intake import CONTEXT, launch_environment, prepare_command, require_startup, save_payload, session_receipt


PROMPT = "Reply to the synthetic worker prompt."
TASK = "Synthetic worker startup receipt."
LARGE_TEXT = "begin required source " + "λ" * (255 * 1024) + " end required source"


class Provider(BaseHTTPRequestHandler):
    def do_POST(self):
        assert self.path == "/v1/responses" and not self.headers.get("Authorization")
        length = int(self.headers["Content-Length"])
        assert 0 < length < 1024 * 1024
        request = json.loads(self.rfile.read(length))
        text = [
            content.get("text", "")
            for message in request["input"]
            for content in message.get("content", [])
        ]
        self.server.observations.append((any(TASK in item for item in text), text.count(PROMPT)))
        if self.server.expected_brief is not None:
            self.server.brief_copies.append(sum(item.count(self.server.expected_brief) for item in text))
        if self.server.before_response is not None:
            self.server.before_response()
        if self.server.tool_actions is not None:
            output = self.server.tool_actions(request)
        else:
            output = None
        response = {"type": "response.completed", "response": {"id": "resp_fixture", "output": []}}
        events = ([{"type": "response.output_item.done", "item": output}] if output else []) + [response]
        wire = "".join(f"data: {json.dumps(event)}\n\n" for event in events).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(wire)))
        self.end_headers()
        self.wfile.write(wire)

    def log_message(self, *_args):
        pass


@contextmanager
def fixture_provider(before_response=None):
    with ThreadingHTTPServer(("127.0.0.1", 0), Provider) as server:
        server.observations = []
        server.before_response = before_response
        server.expected_brief = None
        server.brief_copies = []
        server.tool_actions = None
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


@contextmanager
def fixture_app_server(command, cwd, env):
    with subprocess.Popen(
        command, cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, encoding="utf-8",
    ) as process:
        timer = threading.Timer(10, process.kill)
        timer.start()
        try:
            exchange(process, "initialize", {"clientInfo": {"name": "startup-fixture", "version": "1"}}, 0)
            exchange(process, "initialized")
            yield process
        finally:
            timer.cancel()
            process.kill()
            timer.join()


def trust_fixture_hooks(codex, cwd, env, config, *, app_server=fixture_app_server):
    with app_server([codex, "app-server"], cwd, env) as process:
        [entry] = exchange(process, "hooks/list", {"cwds": [str(cwd)]}, 1)["data"]
    assert not entry["errors"] and entry["hooks"]
    with config.open("a", encoding="utf-8") as stream:
        for hook in entry["hooks"]:
            # Install trust only in this disposable home for the local fixture plugin.
            assert hook["pluginId"] == "agent-turn@tixology"
            digest = re.match(r"sha256:[0-9a-f]{64}", hook["currentHash"])[0]
            stream.write(f'\n[hooks.state.{json.dumps(hook["key"])}]\ntrusted_hash="{digest}"\n')


def fake_turn_service(root):
    binary = root / "tix"
    database = root / "receipt.sqlite3"
    binary.write_text(
        f"#!{sys.executable}\n"
        "import json, sqlite3, sys\n"
        "args = sys.argv[1:]\n"
        "if args[-5:] == ['request', 'POST', '/tasks/worker/policy/check', '--json', '-']:\n"
        "    body = json.load(sys.stdin)\n"
        "    assert body['generation'] == 'a' * 64 and body['revision'] == 1\n"
        "    paths = body['paths']\n"
        "    req = []\n"
        "    if 'private.txt' in paths: req.append(dict(kind='permission', effect='forbid', action='read', path='/task/worker/'))\n"
        "    if 'renamed.txt' in paths: req.append(dict(kind='test', effect='require', test='test-runtime-rename'))\n"
        "    print(json.dumps(dict(format='path-policy-v1', project='fixture', ticket='worker', revision=1,\n"
        "        paths=paths, ready=True, unresolved_paths=body['unknown'], requirements=req,\n"
        "        rules=[dict(id='runtime', revision=1, requirements=req)] if req else [])))\n"
        "    sys.exit(0)\n"
        "if args[-3:] == ['request', 'GET', '/tasks/worker/context/linked']:\n"
        "    print(json.dumps(dict(project='fixture', revision=1, pending_revision=None)))\n"
        "    sys.exit(0)\n"
        "if args[-2:] == ['status', 'worker']:\n"
        "    print(json.dumps(dict(id='worker', status='claimed', claimant='b' * 64, generation='a' * 64)))\n"
        "    sys.exit(0)\n"
        "assert args == ['turn-update', '--stdin'], args\n"
        "turn_id = json.load(sys.stdin)['turn_id']\n"
        f"with sqlite3.connect({str(database)!r}) as db:\n"
        "    db.execute('CREATE TABLE IF NOT EXISTS receipts (turn TEXT PRIMARY KEY, attempts INTEGER)')\n"
        "    fresh = db.execute('INSERT OR IGNORE INTO receipts VALUES (?, 0)', (turn_id,)).rowcount\n"
        "    db.execute('UPDATE receipts SET attempts = attempts + 1 WHERE turn = ?', (turn_id,))\n"
        "sys.exit(3 if fresh else 0)\n",
        encoding="utf-8",
    )
    binary.chmod(0o700)
    return binary, database


@contextmanager
def assigned_host(host, workspace, env, binding, *, before_release=None):
    command = prepare_command(host, env)
    with chdir(workspace):
        receipt_path, receipt = assignment.prepare(env, json.loads(binding.read_text()))
    read_fd, write_fd = os.pipe()
    try:
        with subprocess.Popen(
            [sys.executable, "-c",
             "import os, sys; fd = int(sys.argv[1]); allow = os.read(fd, 1); os.close(fd);"
             " sys.exit(1) if allow != b'1' else os.execvpe(sys.argv[2], sys.argv[2:], os.environ)",
             str(read_fd), *command],
            cwd=workspace, env={**env, assignment.ACTIVATION: str(receipt_path)},
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, pass_fds=(read_fd,),
        ) as child:
            try:
                identity = process_start(child.pid)
                assert identity
                assignment.publish(receipt_path, receipt, child.pid, identity)
                if before_release is not None:
                    before_release()
                os.write(write_fd, b"1")
                yield child
            finally:
                if child.poll() is None:
                    child.kill()
    finally:
        os.close(read_fd)
        os.close(write_fd)
        receipt_path.unlink(missing_ok=True)
        assignment.session_pin(receipt_path).unlink(missing_ok=True)


def run_assigned_host(host, workspace, env, binding):
    with assigned_host(host, workspace, env, binding) as child:
        stdout, stderr = child.communicate(timeout=30)
        if child.returncode:
            raise subprocess.CalledProcessError(child.returncode, host, stdout, stderr)
    return stdout, stderr


def runtime_path_policy(server, host, workspace, env, binding, context, payload):
    subprocess.run(["git", "init", "-q", workspace], check=True)
    (workspace / "private.txt").write_text("SYNTHETIC_PRIVATE_POLICY_MARKER")
    (workspace / "source.txt").write_text("renamed by a verified action")
    subprocess.run(["git", "-C", workspace, "add", "."], check=True)
    subprocess.run(["git", "-C", workspace, "-c", "user.name=Fixture", "-c", "user.email=fixture@invalid",
                    "commit", "--no-gpg-sign", "-qm", "fixture"], check=True)
    payload["policy"]["path_check"] = "path-policy-v1"
    wire = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    context.unlink()
    save_payload(context, {"task": {"id": "worker"}, "revision": 1,
                           "execution_brief": {"payload": payload, "sha256": sha256(wire.encode()).hexdigest()}})
    server.expected_brief = None
    calls = []
    catalog = subprocess.run([host[0], "debug", "models", "--bundled"], env=env, cwd=workspace,
                             check=False, capture_output=True, timeout=10)
    native_models = ([model["slug"] for model in json.loads(catalog.stdout)["models"]
                      if model.get("apply_patch_tool_type") == "freeform"
                      and model.get("shell_type") == "unified_exec"] if catalog.returncode == 0 else [])
    if native_models:
        model = "gpt-5.5" if "gpt-5.5" in native_models else native_models[0]
        host = list(host)
        host[host.index("-m") + 1] = model

    def tools(request):
        previous = json.dumps(request, ensure_ascii=False)
        assert "SYNTHETIC_PRIVATE_POLICY_MARKER" not in previous
        index = len(calls)
        if index == 0:
            command = "cat private.txt"
        elif index == 1:
            assert "prohibits this access" in previous, previous[-4000:]
            command = "mv -- source.txt renamed.txt"
        elif index == 2:
            assert not (workspace / "renamed.txt").exists()
            assert "test-runtime-rename" in previous, previous[-4000:]
            token = re.search("tix-policy-ack:([a-f0-9]{32})", previous)[1]
            command = f"printf '%s\\n' 'tix-policy-ack:{token}'"
        elif index == 3:
            command = calls[1]
        elif index == 4:
            assert (workspace / "renamed.txt").is_file(), previous[-4000:]
            patch = "*** Begin Patch\n*** Add File: ordinary.txt\n+ordinary patch\n*** End Patch"
            patch_tool = next((tool for tool in request["tools"] if tool.get("name") == "apply_patch"), None)
            if patch_tool is not None:
                assert patch_tool["type"] == "custom", patch_tool["type"]
                calls.append(patch)
                return {"id": f"item-{index}", "type": "custom_tool_call", "call_id": f"action-{index}",
                        "name": "apply_patch", "input": patch}
            command = "apply_patch <<'PATCH'\n" + patch + "\nPATCH"
        else:
            assert (workspace / "ordinary.txt").is_file(), request["input"][-3:]
            return None
        calls.append(command)
        return {"id": f"item-{index}", "type": "function_call", "call_id": f"action-{index}",
                "name": "exec_command", "arguments": json.dumps({"cmd": command})}

    server.tool_actions = tools
    run_assigned_host([*host[:-1], "--sandbox", "workspace-write", host[-1]], workspace, env, binding)
    assert len(calls) == 5
    assert (workspace / "renamed.txt").read_text() == "renamed by a verified action"
    patch_tool = "native apply_patch" if calls[-1].startswith("*** Begin Patch") else "shell apply_patch"
    print(f"Native Codex denied a restricted read, gated a rename, and checked {patch_tool}.")


def main():
    codex = shutil.which("codex")
    if not codex:
        raise SystemExit("Install Codex to run this fixture.")
    repo = PLUGIN.parents[1]
    with tempfile.TemporaryDirectory(prefix="tix-codex-startup-") as tmp, fixture_provider() as server:
        root = Path(tmp).resolve()
        workspace = root / "worker"
        workspace.mkdir()
        config_home = root / "codex-home"
        config_home.mkdir(mode=0o700)
        env = {"PATH": os.environ["PATH"], "HOME": str(root), "CODEX_HOME": str(config_home)}
        subprocess.run([codex, "plugin", "marketplace", "add", str(repo)],
                       cwd=workspace, env=env, check=True, capture_output=True, timeout=20)
        install = subprocess.run([codex, "plugin", "add", "agent-turn@tixology", "--json"],
                                 cwd=workspace, env=env, check=True, capture_output=True, timeout=20)
        installed = Path(json.loads(install.stdout)["installedPath"])
        subprocess.run(["diff", "-qr", "-x", "__pycache__", PLUGIN, installed], check=True)
        config = config_home / "config.toml"
        with config.open("a", encoding="utf-8") as stream:
            stream.write(
                f'\n[model_providers.fixture]\nname="fixture"\n'
                f'base_url="http://127.0.0.1:{server.server_port}/v1"\n'
                'wire_api="responses"\nrequest_max_retries=0\nstream_max_retries=0\n'
            )
        trust_fixture_hooks(codex, workspace, env, config)
        binding = root / "binding.json"
        binding.write_text(json.dumps({
            "project": "fixture", "ticket": "worker", "claim": "c" * 64, "generation": "a" * 64,
            "signer": "b" * 64, "origin": "https://fixture.invalid",
        }))
        binding.chmod(0o600)
        context = root / "context.json"
        save_payload(context, {"task": {"id": "worker", "title": TASK}, "revision": 1,
                               "context": {}, "intake": {}})
        binary, database = fake_turn_service(root)
        env.update({
            CONTEXT: str(context), "TIXOLOGY_TURN_BINDING": str(binding),
            "TIXOLOGY_PROFILE": "fixture", "TIXOLOGY_TURN_BINARY": str(binary),
        })
        host = [codex, "-a", "never", "exec", "--ephemeral", "--json", "--skip-git-repo-check",
                "--disable", "apps", "-c", 'model_provider="fixture"', "-m", "gpt-5.4"]
        # Discovery in a plain installer view passes on the same home.
        with fixture_app_server([codex, "app-server"], workspace, env) as process:
            verify_worker_hooks(process, workspace)
        disabled = [*host, "--disable", "codex_hooks", PROMPT]
        with fixture_app_server(probe_command(disabled), workspace, env) as process:
            try:
                verify_worker_hooks(process, workspace)
            except SigningPreflightBlocked as error:
                assert "Codex worker hooks are unavailable" in str(error)
            else:
                raise AssertionError("The worker preflight accepted disabled hooks.")

        # Exercise the failure that an unguarded launch would encounter.
        disabled_env = launch_environment(disabled, binding, managed=True, env=env)
        run_assigned_host(disabled, workspace, disabled_env, binding)
        try:
            require_startup(disabled_env)
        except ValueError as error:
            assert "intake startup hook did not run" in str(error)
        else:
            raise AssertionError("The disabled startup hook created a receipt.")
        assert server.observations == [(False, 1)] and not session_receipt(binding).exists()
        assert not database.exists() and not binding.with_suffix(".json.sqlite3").exists()

        # Restore the launch configuration and use the same private binding.
        host = [*host, PROMPT]
        with fixture_app_server(probe_command(host), workspace, env) as process:
            verify_worker_hooks(process, workspace)
        env = launch_environment(host, binding, managed=True, env=env)
        run_assigned_host(host, workspace, env, binding)
        require_startup(env)
        assert server.observations == [(False, 1), (True, 1)], server.observations
        assert session_receipt(binding).is_file()
        # The first Stop delivery commits and loses its response. Two retry commands
        # produce one replay and one durable service receipt.
        hook = installed / "scripts/turn-update.py"
        for _ in range(2):
            subprocess.run([sys.executable, hook, "retry"], cwd=workspace, env=env,
                           check=True, capture_output=True, timeout=10)
        with closing(sqlite3.connect(database)) as db:
            assert db.execute("SELECT attempts FROM receipts").fetchall() == [(2,)]
        with closing(sqlite3.connect(binding.with_suffix(".json.sqlite3"))) as db:
            assert db.execute("SELECT delivery FROM updates").fetchall() == [("accepted",)]
        context.unlink()
        payload = {
            "format": "execution-brief-v1", "project": "fixture", "generation": "a" * 64, "revision": 1,
            "task": {"id": "worker", "title": TASK, "status": "claimed", "document": {"description": LARGE_TEXT}},
            "progress": {}, "rules": [], "policy": {"ready": True, "requirements": [],
                                                   "conflicts": [], "missing_permissions": []},
            "workflow": None, "references": [], "dependencies": [], "pending_changes": [], "blockers": [],
            "state": None, "verification": [], "review": "pending",
            "input_revisions": {"pinned": 1, "live": 1, "pending": None, "policy": []},
        }
        wire = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        brief = {"payload": payload, "sha256": sha256(wire.encode()).hexdigest()}
        save_payload(context, {"task": {"id": "worker"}, "revision": 1, "context": {}, "intake": {},
                               "execution_brief": brief})
        server.expected_brief = wire
        env = launch_environment(host, binding, managed=True, env=env)
        run_assigned_host(host, workspace, env, binding)
        require_startup(env)
        assert server.brief_copies == [1], server.brief_copies
        expected_requests = len(server.observations)
        context.with_suffix(".started").unlink()
        env = launch_environment(host, binding, managed=True, env=env)
        with assigned_host(host, workspace, env, binding,
                           before_release=lambda: context.write_text('{"changed":true}')) as child:
            child.communicate(timeout=30)
        assert len(server.observations) == expected_requests, "the provider saw a prompt without a usable brief"
        assert not context.with_suffix(".started").exists()
        print("Trusted startup, a full 511 KiB brief, tamper hold, and one-effect Stop replay passed.")
        env = launch_environment(host, binding, managed=True, env=env)
        runtime_path_policy(server, host, workspace, env, binding, context, payload)


if __name__ == "__main__":
    main()
