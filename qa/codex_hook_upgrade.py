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
import select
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
        self.marketplace_registered = False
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
                files[path.relative_to(root)] = (path.read_bytes(), bool(path.stat().st_mode & 0o100))
        return files

    def extract(self, revision):
        archive = subprocess.check_output(
            ["git", "archive", revision, ".agents/plugins/marketplace.json", "integrations/agent-turn"], cwd=ROOT
        )
        # The previous release may have files the new release no longer ships.
        extracted = self.market / "integrations"
        if extracted.is_dir():
            shutil.rmtree(extracted)
        with tarfile.open(fileobj=io.BytesIO(archive)) as tree:
            tree.extractall(self.market, filter="data")
        return self.market / "integrations/agent-turn"

    def install(self, revision):
        source = self.extract(revision)
        expected_files = self.inventory(source)
        if not self.marketplace_registered:
            self.command(["codex", "plugin", "marketplace", "add", str(self.market), "--json"])
            self.marketplace_registered = True
        info = json.loads(self.command(["codex", "plugin", "add", "agent-turn@tixology", "--json"]).stdout)
        version = json.loads((source / "plugin.json").read_text())["version"]
        cache = self.home / "plugins/cache/tixology/agent-turn" / version
        if info["pluginId"] != "agent-turn@tixology" or Path(info["installedPath"]) != cache:
            raise AssertionError(f"Unexpected installed path: {info}")

        if expected_files != self.inventory(cache) or expected_files != self.inventory(source):
            raise AssertionError("Installed bytes or executable modes differ from the Git snapshot")
        return cache / "hooks/hooks.json"

    def review(self, manifest, expected_status):
        with self.review_session(manifest, expected_status):
            pass

    @contextmanager
    def review_session(self, manifest, expected_status):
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
        ready = self.command(["bash", ROOT / "setup.sh", "--check-codex-hooks"], check=False)
        if ready.returncode != 1 or "requires review of agent-turn@tixology hooks" not in ready.stderr:
            raise AssertionError("Installer did not report hooks requiring native review")
        count = len(hooks)
        with self.terminal_session() as (_, master, stream, screen):
            until = time.monotonic() + 30
            while time.monotonic() < until:
                if select.select([master], [], [], .1)[0]:
                    stream.feed(os.read(master, 65536))
                if review_selection("\n".join(screen.display), count):
                    time.sleep(.3)
                    os.write(master, b"\x1b[B")
                    break
            else:
                raise AssertionError(f"Missing expected {count}-hook native review prompt")
            while time.monotonic() < until:
                if select.select([master], [], [], .1)[0]:
                    stream.feed(os.read(master, 65536))
                if any(line.strip() == "› 2. Trust all and continue" for line in screen.display):
                    os.write(master, b"\r")
                    break
            else:
                raise AssertionError("Native review did not select trust")
            while time.monotonic() < until:
                if self.command(["bash", ROOT / "setup.sh", "--check-codex-hooks"], check=False).returncode == 0:
                    yield
                    return
                if select.select([master], [], [], .1)[0]:
                    stream.feed(os.read(master, 65536))
            raise AssertionError("Native installer readiness did not pass after review")

    @contextmanager
    def terminal_session(self):
        import pyte
        from ptyprocess import PtyProcess

        codex = ["codex", "--no-daemon", "-c", "analytics.enabled=false",
                 "-c", "check_for_update_on_startup=false", "-c", 'model_provider="fixture"',
                 "-c", 'model_providers.fixture.name="fixture"',
                 "-c", 'model_providers.fixture.base_url="http://127.0.0.1:1/v1"']
        screen = pyte.Screen(140, 50)
        stream = pyte.ByteStream(screen)
        proc = PtyProcess.spawn(codex, cwd=self.workspace, env=dict(self.env, TERM="screen"), dimensions=(50, 140))
        master = proc.fileno()
        try:
            yield proc.pid, master, stream, screen
        finally:
            proc.close(force=True)

    @contextmanager
    def active_terminal(self):
        with self.terminal_session() as (pid, master, stream, _):
            deadline = time.monotonic() + 15
            prefix = b"n" + os.fsencode(self.home) + b"/"
            while time.monotonic() < deadline:
                opened = subprocess.run(["lsof", "-nP", "-p", str(pid), "-F0n"],
                                        capture_output=True, timeout=5)
                if any(field.startswith(prefix) for field in opened.stdout.split(b"\0")):
                    yield
                    return
                if select.select([master], [], [], .1)[0]:
                    stream.feed(os.read(master, 65536))
            raise AssertionError("Codex terminal did not open files in its home")


def completed_lookup(trace, url, ref):
    if not trace.exists():
        return False
    # Git can still be writing the final record.
    lines = trace.read_text().split("\n")[:-1]
    events = [json.loads(line) for line in lines]
    lookups = {
        event["sid"] for event in events
        if event.get("event") == "start" and event["argv"][-3:] == ["ls-remote", url, ref]
    }
    return any(event.get("event") == "exit" and event["sid"] in lookups and event["code"] == 0
               for event in events)


def wait_for_refresh(trace, url, ref, old_cache, refreshed):
    # Leave time to release the loopback model before its 45-second timeout.
    deadline = time.monotonic() + 30
    while True:
        lookup = completed_lookup(trace, url, ref)
        if lookup and (refreshed is None or (not old_cache.exists() and refreshed.is_file())):
            return
        if time.monotonic() >= deadline:
            new_file = refreshed.is_file() if refreshed is not None else None
            raise AssertionError(f"Startup did not complete marketplace refresh for {ref}: "
                                 f"lookup={lookup} old_cache={old_cache.exists()} new_file={new_file}")
        time.sleep(.05)


class GitMarketplace(Fixture):
    url = "https://fixture.invalid/market.git"
    ref = "session-pin"

    def __init__(self, directory, pinned=False, trace_hook_launch=False):
        directory.mkdir()
        super().__init__(directory, trace_hook_launch=trace_hook_launch)
        self.env.update({
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_ALLOW_PROTOCOL": "file",
        })
        self.command(["git", "config", "--global", f"url.{self.market.as_uri()}.insteadOf", self.url])
        self.git("init", "-qb", "main")
        self.old, self.old_files = self.publish(PREVIOUS)
        self.git("tag", self.ref)
        registration = ["codex", "plugin", "marketplace", "add", self.url, "--json"]
        if pinned:
            registration.extend(["--ref", self.ref])
        self.command(registration)
        info = json.loads(self.command(["codex", "plugin", "add", "agent-turn@tixology", "--json"]).stdout)
        if info["pluginId"] != "agent-turn@tixology" or Path(info["installedPath"]) != self.old.parent.parent:
            raise AssertionError(f"Unexpected installation: {info}")
        self.check_cache(self.old, self.old_files)
        self.review(self.old, "untrusted")

    def git(self, *args):
        return self.command(["git", "-C", self.market, *args]).stdout.strip()

    def publish(self, revision):
        source = self.extract(revision)
        self.git("add", "-A")
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@invalid",
                 "commit", "--no-gpg-sign", "-qm", revision)
        version = json.loads((source / "plugin.json").read_text())["version"]
        manifest = self.home / "plugins/cache/tixology/agent-turn" / version / "hooks/hooks.json"
        return manifest, self.inventory(source)

    def check_cache(self, manifest, expected):
        actual = self.inventory(manifest.parent.parent)
        changed = sorted(path for path in actual.keys() | expected.keys() if actual.get(path) != expected.get(path))
        if changed:
            raise AssertionError(f"Cache bytes or executable modes differ: {manifest}: {changed}")

    def release_pin(self):
        config = self.home / "config.toml"
        text = config.read_text()
        setting = f'ref = "{self.ref}"\n'
        if text.count(setting) != 1:
            raise AssertionError("Expected one temporary marketplace ref")
        config.write_text(text.replace(setting, "", 1))

    def explicit_upgrade(self):
        result = json.loads(self.command([
            "codex", "plugin", "marketplace", "upgrade", "tixology", "--json",
        ]).stdout)
        if result["selectedMarketplaces"] != ["tixology"] or len(result["upgradedRoots"]) != 1 or result["errors"]:
            raise AssertionError(f"Marketplace did not upgrade: {result}")

    def startup(self, refreshed=None):
        trace = self.root / "startup-git.jsonl"
        trace.unlink(missing_ok=True)
        with loopback_model() as (server, url):
            command = [
                "codex", "exec", "--ephemeral", "--skip-git-repo-check",
                "-c", 'model_provider="fixture"', "-c", 'model_providers.fixture.name="fixture"',
                "-c", f'model_providers.fixture.base_url="{url}"',
                "-c", "analytics.enabled=false", "-c", "check_for_update_on_startup=false",
                "-c", 'approval_policy="never"', "--sandbox", "read-only", "Run pwd",
            ]
            env = {**self.env, "GIT_TRACE2_EVENT": str(trace)}
            with subprocess.Popen(command, cwd=self.workspace, env=env, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True) as proc:
                try:
                    if not server.requested.wait(15):
                        raise AssertionError("Ordinary Codex startup did not reach the loopback model")
                    ref = "HEAD" if refreshed else self.ref
                    wait_for_refresh(trace, self.url, ref, self.old.parent.parent, refreshed)
                    server.proceed.set()
                    output, _ = proc.communicate(timeout=15)
                    if proc.returncode:
                        raise AssertionError(f"Ordinary Codex startup failed: {output}")
                finally:
                    server.proceed.set()
                    if proc.poll() is None:
                        stop_process(proc, 5)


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
def client(fixture, url, *, overrides=(), command=None):
    cmd = ["codex", "app-server", "--listen", "stdio://", "-c", 'model_provider="fixture"',
           "-c", 'model_providers.fixture.name="fixture"',
           "-c", f'model_providers.fixture.base_url="{url}"', "-c", 'analytics.enabled=false',
           "-c", "check_for_update_on_startup=false", "-c", "model_providers.fixture.request_max_retries=0",
           "-c", "model_providers.fixture.stream_max_retries=0"]
    cmd = [*(command or cmd), *overrides]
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
def loopback_model():
    with ThreadingHTTPServer(("127.0.0.1", 0), Responses) as server:
        server.requested = threading.Event()
        server.proceed = threading.Event()
        server_thread = threading.Thread(target=server.serve_forever, daemon=True)
        server_thread.start()
        try:
            yield server, f"http://127.0.0.1:{server.server_port}/v1"
        finally:
            server.proceed.set()
            server.shutdown()
            server_thread.join(timeout=5)


@contextmanager
def native_host(fixture, *, overrides=(), resume=None, persistent=False, observe_thread=None):
    with loopback_model() as (server, url):
        with client(fixture, url, overrides=overrides) as (send, responses):
            method = "thread/resume" if resume else "thread/start"
            selection = {"threadId": resume} if resume else {"ephemeral": not persistent}
            thread_id = send(method, {"cwd": str(fixture.workspace), "sandbox": "read-only",
                                     "approvalPolicy": "never", **selection}, 2)["thread"]["id"]
            if observe_thread:
                observe_thread(thread_id)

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


def exercise_installer(directory, trace_hook_launch=False):
    fixture = Fixture(directory, trace_hook_launch=trace_hook_launch)
    checkout = fixture.market
    subprocess.run(["git", "clone", "--quiet", "--shared", "--no-checkout", str(ROOT), str(checkout)],
                   check=True)
    fixture.command(["git", "-C", checkout, "checkout", "--quiet", "--detach", PREVIOUS])
    previous = fixture.install(PREVIOUS)
    fixture.command(["git", "-C", checkout, "checkout", "--quiet", "--detach", NEXT])
    tools = fixture.root / "tools"
    tools.mkdir()
    gh = tools / "gh"
    gh.write_text("""#!/bin/sh
set -eu
case "$*" in
    "api "*"/releases/latest "*) echo v1.2.3 ;;
    "api "*"/git/ref/tags/v1.2.3 "*) printf 'commit\t%s\n' "$FIXTURE_REVISION" ;;
    "release download "*)
        for output do :; done
        printf '#!/bin/sh\nexit 2\n' > "$output" ;;
    "attestation verify "*)
        [ -z "${FIXTURE_REJECT:-}" ] || exit 1
        if [ -n "${FIXTURE_PAUSE:-}" ]; then
            touch "$FIXTURE_PAUSE.ready"
            while [ ! -f "$FIXTURE_PAUSE.go" ]; do sleep 0.05; done
        fi
        echo true ;;
    *) exit 1 ;;
esac
""")
    gh.chmod(0o755)
    install_dir = fixture.root / "bin"
    revision = fixture.command(["git", "-C", checkout, "rev-parse", "HEAD"]).stdout.strip()
    fixture.env.update(PATH=f"{tools}:{fixture.env['PATH']}",
                       TIX_INSTALL_DIR=str(install_dir), FIXTURE_REVISION=revision)
    setup = ["bash", ROOT / "setup.sh", "--codex-plugin", checkout]
    config = fixture.home / "config.toml"
    plugins = fixture.home / "plugins"
    current = fixture.home / "plugins/cache/tixology/agent-turn" / json.loads(
        (checkout / "integrations/agent-turn/plugin.json").read_text()
    )["version"] / "hooks/hooks.json"

    def require_deferral(command):
        before = config.read_bytes(), fixture.inventory(plugins)
        result = fixture.command(command, check=False)
        if result.returncode != 1 or "Codex plugin upgrade deferred" not in result.stderr:
            raise AssertionError(f"Installer did not defer a live upgrade: {result.stderr}")
        if before != (config.read_bytes(), fixture.inventory(plugins)) or install_dir.exists():
            raise AssertionError("Deferral changed the installation")

    alias = fixture.root / "codex home alias"
    alias.symlink_to(fixture.home, target_is_directory=True)
    with fixture.review_session(previous, "untrusted"):
        require_deferral(["env", f"CODEX_HOME={alias}", *setup])
    with native_host(fixture) as turn:
        require_turn(turn(), previous)
        require_turn(turn(lambda: require_deferral(setup)), previous)
    other_root = fixture.root / "other"
    other_root.mkdir()
    other = Fixture(other_root)
    other_previous = other.install(PREVIOUS)
    pause = fixture.root / "attestation"
    before = config.read_bytes(), fixture.inventory(plugins)
    with subprocess.Popen(
        setup, cwd=fixture.workspace, env=dict(fixture.env, FIXTURE_PAUSE=str(pause)),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    ) as installer:
        try:
            deadline = time.monotonic() + 10
            while not pause.with_suffix(".ready").exists():
                if installer.poll() is not None or time.monotonic() >= deadline:
                    raise AssertionError("Installer did not reach attestation")
                time.sleep(0.05)
            rival = fixture.command(["env", f"CODEX_HOME={alias}", "FIXTURE_REJECT=1", *setup], check=False)
            unrelated = fixture.command(
                ["env", f"CODEX_HOME={other.home}", "FIXTURE_REJECT=1", *setup], check=False
            )
            if unrelated.returncode != 1 or "Attestation verification failed" not in unrelated.stderr:
                raise AssertionError(f"Installer blocked a writer for a different home: {unrelated.stderr}")
            with other.review_session(other_previous, "untrusted"):
                with fixture.active_terminal(), native_host(fixture) as turn:
                    require_turn(turn(), previous)

                    def resume_install():
                        pause.with_suffix(".go").touch()
                        _, stderr = installer.communicate(timeout=30)
                        if installer.returncode != 1 or "Exit Codex sessions" not in stderr:
                            raise AssertionError(f"Installer missed the session started during attestation: {stderr}")

                    require_turn(turn(resume_install), previous)
            if rival.returncode != 1 or "another setup" not in rival.stderr:
                raise AssertionError(f"A second installer entered the same home: {rival.stderr}")
            if before != (config.read_bytes(), fixture.inventory(plugins)) or install_dir.exists():
                raise AssertionError("Late deferral changed the installation")
        finally:
            pause.with_suffix(".go").touch()
            if installer.poll() is None:
                stop_process(installer, 5)

    with other.active_terminal():
        for _ in range(2):
            result = fixture.command(setup, check=False)
            if result.returncode != 1 or "requires review of agent-turn@tixology hooks" not in result.stderr:
                raise AssertionError(f"Upgrade failed to reach native review: {result.stderr}")
    fixture.review(current, "modified")
    fixture.command(setup)
    with native_host(fixture) as turn:
        require_turn(turn(), current)
    fixture.command(["git", "-C", checkout, "checkout", "--quiet", "--detach", PREVIOUS])
    fixture.env["FIXTURE_REVISION"] = fixture.command(
        ["git", "-C", checkout, "rev-parse", "HEAD"]
    ).stdout.strip()
    result = fixture.command(setup, check=False)
    if result.returncode:
        if "requires review of agent-turn@tixology hooks" not in result.stderr:
            raise AssertionError(f"Rollback failed: {result.stderr}")
        fixture.review(previous, "modified")
        fixture.command(setup)
    with native_host(fixture) as turn:
        require_turn(turn(), previous)
    print("Verified installer deferral, original hooks, upgrade retry, fresh native review, and rollback.")


def exercise_marketplace_pin(directory, trace_hook_launch=False):
    for route in ("startup", "explicit", "pinned"):
        fixture = GitMarketplace(directory / route, pinned=route == "pinned", trace_hook_launch=trace_hook_launch)
        with native_host(fixture) as turn:
            require_turn(turn(), fixture.old)

            def upgrade():
                current, files = fixture.publish(NEXT)
                replacement.extend((current, files))
                if route == "explicit":
                    fixture.explicit_upgrade()
                elif route == "pinned":
                    fixture.startup()
                    fixture.check_cache(fixture.old, fixture.old_files)
                    if current.exists():
                        raise AssertionError("Pinned marketplace installed the new version")
                    # Model a home where both verified release directories are already present.
                    shutil.copytree(fixture.market / "integrations/agent-turn", current.parent.parent)
                    fixture.startup()
                    fixture.check_cache(fixture.old, fixture.old_files)
                    fixture.check_cache(current, files)
                else:
                    fixture.startup(refreshed=current)

            replacement = []
            receipts = turn(upgrade)
        current, files = replacement
        if route == "pinned":
            require_turn(receipts, fixture.old)
            shutil.rmtree(current.parent.parent)
            fixture.release_pin()
            fixture.startup(refreshed=current)
        elif span_result(receipts, fixture.old) != "missing_original_cache":
            raise AssertionError(f"{route} did not reproduce the known in-flight cache failure")
        if fixture.old.parent.parent.exists():
            raise AssertionError(f"{route} left the original cache present after refresh")
        fixture.check_cache(current, files)
        fixture.review(current, "modified")
        with native_host(fixture) as turn:
            require_turn(turn(), current)
        print(f"{route}: verified old and new cache state, native review, and both hook receipts", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--require-continuity", action="store_true",
                        help="also require both hooks of the in-flight turn to complete from the original installation")
    parser.add_argument("--installer", action="store_true", help="exercise setup.sh with live Codex hosts")
    parser.add_argument("--trace-hook-launch", action="store_true",
                        help="show the native command runner trace on stderr")
    parser.add_argument("--marketplace-pin", action="store_true",
                        help="compare native Git marketplace startup, explicit upgrade, and a temporary ref pin")
    args = parser.parse_args()
    if args.marketplace_pin and (args.require_continuity or args.installer):
        parser.error("--marketplace-pin selects a separate test from --installer or --require-continuity")
    with tempfile.TemporaryDirectory(prefix="tix-upgrade-", dir="/tmp") as tmp:
        if args.marketplace_pin:
            exercise_marketplace_pin(Path(tmp), trace_hook_launch=args.trace_hook_launch)
        elif args.installer:
            exercise_installer(Path(tmp), trace_hook_launch=args.trace_hook_launch)
        else:
            exercise(Path(tmp), args.require_continuity, trace_hook_launch=args.trace_hook_launch)
