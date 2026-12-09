"""Exercise a local agent-turn plugin update in a private native Codex session."""

import argparse
from collections import Counter
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import queue
import shutil
import subprocess
import tarfile
import tempfile
import threading
import time


ROOT = Path(__file__).resolve().parents[1]
PREVIOUS = "82d07ad89dd72470edb2e7747e799fc243e345a2"
NEXT = "3e9041e2c0cb5aacbc15941ac00ba99dced5a0af"


def review_selection(screen, hook_count):
    lines = [line.strip() for line in screen.splitlines() if line.strip()]
    expected = [
        "Hooks need review", f"{hook_count} hooks are new or changed.",
        "Hooks can run outside the sandbox after you trust them.",
        "› 1. Review hooks", "2. Trust all and continue",
        "3. Continue without trusting (hooks won't run)", "enter confirm · esc skip",
    ]
    if lines == expected:
        return ("Down", "Enter")
    return None


def span_result(hooks, manifest):
    relevant = [hook for hook in hooks if hook["eventName"] in ("postToolUse", "stop")]
    if sorted(hook["eventName"] for hook in relevant) != ["postToolUse", "stop"]:
        raise AssertionError(f"Missing or duplicate hook receipts: {relevant}")
    if any(hook["sourcePath"] != str(manifest) for hook in relevant):
        raise AssertionError(f"Unexpected hook source: {relevant}")
    if all(hook["status"] == "completed" for hook in relevant):
        return "completed"
    error = {"kind": "error", "text": "No such file or directory (os error 2)"}
    if all(hook["status"] == "failed" and error in hook.get("entries", []) for hook in relevant):
        return "missing_original_cache"
    raise AssertionError(f"Unexpected hook result: {relevant}")


def require_turn(hooks, manifest):
    if span_result(hooks, manifest) != "completed":
        raise AssertionError(f"Original hooks did not complete: {hooks}")


class Fixture:
    def __init__(self, directory, trace_hook_launch=False):
        self.root = directory.resolve()
        self.workspace = self.root / "work"
        self.market = self.root / "market"
        self.home = self.root / "codex"
        for name in ("work", "home", "market", "codex", "tmp"):
            (self.root / name).mkdir()
        self.env = {
            "HTTP_PROXY": "http://127.0.0.1:1", "HTTPS_PROXY": "http://127.0.0.1:1",
            "NO_PROXY": "127.0.0.1,localhost", "DO_NOT_TRACK": "1",
            "HOME": str(self.root / "home"), "CODEX_HOME": str(self.home),
            "TMPDIR": str(self.root / "tmp"), "TERM": "xterm-256color",
            "PATH": os.environ["PATH"], "LANG": "en_US.UTF-8", "PYTHONDONTWRITEBYTECODE": "1",
        }
        self.trace_hook_launch = trace_hook_launch
        if trace_hook_launch:
            self.env.update(RUST_LOG="codex_hooks::engine::command_runner=trace", LOG_FORMAT="json")

    def command(self, args, check=True):
        return subprocess.run(args, cwd=self.workspace, env=self.env, check=check,
                              capture_output=True, text=True, timeout=45)

    @staticmethod
    def inventory(root):
        files = {}
        for path in root.rglob("*"):
            if path.is_symlink():
                raise AssertionError(f"Unexpected symlink {path}")
            if path.is_file():
                files[path.relative_to(root)] = (path.read_bytes(), path.stat().st_mode & 0o111)
        return files

    def install(self, revision):
        archive = subprocess.check_output(
            ["git", "archive", revision, ".agents/plugins/marketplace.json", "integrations/agent-turn"], cwd=ROOT
        )
        # The previous release may have files the new release no longer ships.
        extracted = self.market / "integrations"
        if extracted.is_dir():
            shutil.rmtree(extracted)
        with tarfile.open(fileobj=io.BytesIO(archive)) as tree:
            tree.extractall(self.market, filter="data")
        source = self.market / "integrations/agent-turn"
        expected_files = self.inventory(source)
        if revision == PREVIOUS:
            self.command(["codex", "plugin", "marketplace", "add", str(self.market), "--json"])
        info = json.loads(self.command(["codex", "plugin", "add", "agent-turn@tixology", "--json"]).stdout)
        version = json.loads((source / "plugin.json").read_text())["version"]
        cache = self.home / "plugins/cache/tixology/agent-turn" / version
        if info["pluginId"] != "agent-turn@tixology" or Path(info["installedPath"]) != cache:
            raise AssertionError(f"Unexpected installed path: {info}")

        if expected_files != self.inventory(cache) or expected_files != self.inventory(source):
            raise AssertionError("Installed bytes or executable modes differ from the Git snapshot")
        return cache / "hooks/hooks.json"

    def review(self, manifest, expected_status):
        # Only the locally installed, byte-verified Git snapshot is enabled in this new home.
        groups = json.loads(manifest.read_text())["hooks"]
        root = str(manifest.parent.parent)
        expected = Counter((event.lower(), handler["command"].replace("${CLAUDE_PLUGIN_ROOT}", root))
                           for event, groups_for_event in groups.items()
                           for group in groups_for_event for handler in group["hooks"])
        with client(self, "http://127.0.0.1:1/v1") as (send, _):
            entry, = send("hooks/list", {"cwds": [str(self.workspace)]}, 2)["data"]
        hooks = entry["hooks"]
        if entry["errors"] or Counter((hook["eventName"].lower(), hook.get("command")) for hook in hooks) != expected:
            raise AssertionError(f"Unexpected native hook inventory {entry}")
        if any(hook["pluginId"] != "agent-turn@tixology" or hook["source"] != "plugin"
               or not hook["enabled"] or hook["sourcePath"] != str(manifest)
               or hook["trustStatus"] != expected_status for hook in hooks):
            raise AssertionError(f"Unexpected native hook provenance or trust state {hooks}")
        count = len(hooks)
        ready = self.command(["bash", ROOT / "setup.sh", "--check-codex-hooks"], check=False)
        if ready.returncode != 1 or "requires review of agent-turn@tixology hooks" not in ready.stderr:
            raise AssertionError("Installer did not report hooks requiring native review")
        tmux = ["tmux", "-S", str(self.root / "tmux.sock"), "-f", "/dev/null"]
        codex = ["codex", "--no-daemon", "-c", "analytics.enabled=false",
                 "-c", "check_for_update_on_startup=false", "-c", 'model_provider="fixture"',
                 "-c", 'model_providers.fixture.name="fixture"',
                 "-c", 'model_providers.fixture.base_url="http://127.0.0.1:1/v1"']
        self.command([*tmux, "new-session", "-d", "-s", "review", "-x", "140", "-y", "50", *codex])
        try:
            until = time.monotonic() + 30
            while time.monotonic() < until:
                screen = self.command([*tmux, "capture-pane", "-pt", "review"]).stdout
                keys = review_selection(screen, count)
                if keys:
                    self.command([*tmux, "send-keys", "-t", "review", *keys])
                    break
                time.sleep(.1)
            else:
                raise AssertionError(f"Missing expected {count}-hook native review prompt: {screen}")
            while time.monotonic() < until:
                if self.command(["bash", ROOT / "setup.sh", "--check-codex-hooks"], check=False).returncode == 0:
                    return
                time.sleep(.1)
            raise AssertionError("Native installer readiness did not pass after review")
        finally:
            self.command([*tmux, "kill-server"], check=False)


class Responses(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.headers.get("Authorization") or self.path != "/v1/responses":
            self.send_error(403)
            return
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.requested.set()
        if not self.server.proceed.wait(45):
            self.send_error(504)
            return
        if request["input"][-1].get("type") == "function_call_output":
            item = {"id": "message", "type": "message", "role": "assistant", "status": "completed",
                    "content": [{"type": "output_text", "text": "done", "annotations": []}]}
        else:
            item = {"id": "item", "type": "function_call", "call_id": "call",
                    "name": "exec_command", "arguments": json.dumps({"cmd": "pwd"})}
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        for event, payload in [
            ("response.created", {"response": {"id": "fixture"}}),
            ("response.output_item.done", {"item": item}),
            ("response.completed", {"response": {"id": "fixture", "status": "completed", "output": []}}),
        ]:
            data = json.dumps({"type": event, **payload})
            self.wfile.write(f"event: {event}\ndata: {data}\n\n".encode())

    def log_message(self, *args):
        pass


def next_message(responses, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("Codex did not finish the operation before its deadline")
    try:
        return responses.get(timeout=remaining)
    except queue.Empty as error:
        raise TimeoutError("Codex did not reply before its deadline") from error


def stop_process(proc, timeout):
    proc.terminate()
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=timeout)


@contextmanager
def client(fixture, url):
    cmd = ["codex", "app-server", "--listen", "stdio://", "-c", 'model_provider="fixture"',
           "-c", 'model_providers.fixture.name="fixture"',
           "-c", f'model_providers.fixture.base_url="{url}"', "-c", 'analytics.enabled=false',
           "-c", "check_for_update_on_startup=false", "-c", "model_providers.fixture.request_max_retries=0",
           "-c", "model_providers.fixture.stream_max_retries=0"]
    stderr = None if fixture.trace_hook_launch else subprocess.DEVNULL
    with subprocess.Popen(cmd, cwd=fixture.workspace, env=fixture.env, text=True, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=stderr) as proc:
        responses = queue.Queue()

        def read():
            for line in proc.stdout:
                responses.put(json.loads(line))
            responses.put(None)

        threading.Thread(target=read, daemon=True).start()

        def send(method, params, request_id=None):
            request = {"method": method, "params": params}
            if request_id is not None:
                request["id"] = request_id
            proc.stdin.write(json.dumps(request) + "\n")
            proc.stdin.flush()
            if request_id is not None:
                deadline = time.monotonic() + 60
                while (message := next_message(responses, deadline)) is not None:
                    if message.get("id") == request_id:
                        return message["result"]
                raise RuntimeError("Codex exited before its reply")

        try:
            send("initialize", {"clientInfo": {"name": "tixology-upgrade-qa", "version": "1"}}, 1)
            send("initialized", {})
            yield send, responses
        finally:
            stop_process(proc, 5)


@contextmanager
def native_host(fixture):
    with ThreadingHTTPServer(("127.0.0.1", 0), Responses) as server:
        server.requested = threading.Event()
        server.proceed = threading.Event()
        server_thread = threading.Thread(target=server.serve_forever, daemon=True)
        server_thread.start()
        try:
            with client(fixture, f"http://127.0.0.1:{server.server_port}/v1") as (send, responses):
                thread_id = send("thread/start", {"cwd": str(fixture.workspace), "ephemeral": True,
                                                  "sandbox": "read-only", "approvalPolicy": "never"}, 2)["thread"]["id"]

                def turn(during_request=None):
                    server.requested.clear()
                    server.proceed.clear()
                    send("turn/start", {"threadId": thread_id, "input": [{"type": "text", "text": "Run pwd"}]}, 3)
                    if not server.requested.wait(30):
                        raise AssertionError("Codex did not call the local provider")
                    if during_request:
                        during_request()
                    server.proceed.set()
                    hooks = []
                    deadline = time.monotonic() + 60
                    while (message := next_message(responses, deadline)) is not None:
                        if message.get("method") == "hook/completed":
                            hooks.append(message["params"]["run"])
                        if message.get("method") == "turn/completed":
                            if message["params"]["turn"]["status"] != "completed":
                                raise AssertionError(message["params"]["turn"]["error"])
                            return hooks
                    raise RuntimeError("Codex exited during the turn")

                yield turn
        finally:
            server.proceed.set()
            server.shutdown()
            server_thread.join(timeout=5)


def exercise(directory, require_continuity, trace_hook_launch=False):
    fixture = Fixture(directory, trace_hook_launch=trace_hook_launch)
    previous = fixture.install(PREVIOUS)
    fixture.review(previous, "untrusted")
    with native_host(fixture) as turn:
        require_turn(turn(), previous)
        replacement = []

        def upgrade():
            replacement.append(fixture.install(NEXT))

        receipts = turn(upgrade)
    current, = replacement
    fixture.review(current, "modified")
    with native_host(fixture) as turn:
        require_turn(turn(), current)
    print("Verified initial install, native review, upgrade, and fresh Stop and PostToolUse hooks.", flush=True)
    print(json.dumps([hook for hook in receipts if hook["eventName"] in ("postToolUse", "stop")]), flush=True)
    result = span_result(receipts, previous)
    if result == "missing_original_cache" and previous.parent.parent.exists():
        raise AssertionError("Native hooks reported a missing file but the original cache still exists")
    print(f"In-flight hooks: {result}", flush=True)
    if require_continuity:
        require_turn(receipts, previous)
        print("The in-flight turn also completed both hooks from its original installation.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--require-continuity", action="store_true",
                        help="also require both hooks of the in-flight turn to complete from the original installation")
    parser.add_argument("--trace-hook-launch", action="store_true",
                        help="show the native command runner trace on stderr")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="tix-upgrade-", dir="/tmp") as tmp:
        exercise(Path(tmp), args.require_continuity, trace_hook_launch=args.trace_hook_launch)
