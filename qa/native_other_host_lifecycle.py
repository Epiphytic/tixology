"""Exercise OpenCode and Antigravity against synthetic loopback providers."""

from contextlib import contextmanager
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import sys
from threading import Event, Thread
from time import monotonic, sleep

from host_telemetry_probe import LocalServer, QuietHandler
from native_host_lifecycle import PLUGIN, fixture_child, run_lane
from opencode_adapter import OpenCodeSession, RecoveryHold, request_from_environment


PASSWORD = "synthetic-loopback-only"
INITIAL = "B3_ORIGINAL_PROMPT_6c6a"
FOLLOW_UP = "B3_NEXT_PROMPT_a370"
FRESH = "B3_FRESH_PROMPT_2e72"
SUMMARY = "B3_SYNTHETIC_SUMMARY_18fb"


def fixture_summary():
    return (
        f"## Objective\n- {SUMMARY}\n\n"
        "## Requirements\n- Local fixture only\n\n## Decisions\n- (none)\n\n"
        "## Work State\n### Completed\n- Initial fixture turn\n\n### Active\n- (none)\n\n"
        "### Blocked\n- (none)\n\n## Next Move\n1. Continue the fixture\n\n"
        "## Relevant Files\n- (none)\n\n## Important Context\n- (none)"
    )


def isolated(root):
    proxy = "http://127.0.0.1:1"
    return {"HOME": str(root), "PATH": os.environ["PATH"],
            "XDG_CONFIG_HOME": str(root / "config"), "XDG_DATA_HOME": str(root / "data"),
            "XDG_CACHE_HOME": str(root / "cache"), "XDG_STATE_HOME": str(root / "state"),
            "HTTP_PROXY": proxy, "HTTPS_PROXY": proxy, "ALL_PROXY": proxy, "NO_PROXY": "127.0.0.1,localhost",
            "OPENCODE_DISABLE_AUTOUPDATE": "1", "OPENCODE_DISABLE_MODELS_FETCH": "1",
            "OPENCODE_DISABLE_FILEWATCHER": "1", "OPENCODE_FILEWATCHER_DISABLE": "1",
            "OPENCODE_DISABLE_FREE_MODELS": "1", "OPENCODE_PASSWORD": PASSWORD,
            "PYTHONDONTWRITEBYTECODE": "1"}


class Provider(QuietHandler):
    def do_POST(self):
        request = self.read_json()
        self.server.observations.append((self.path, request))
        if "/chat/completions" in self.path:
            is_compaction = any("<template>" in message.get("content", "")
                                for message in request["messages"] if isinstance(message.get("content"), str))
            text = "FIXTURE_ASSISTANT"
            if is_compaction:
                self.server.compaction_started.set()
                if not self.server.release_compaction.wait(10):
                    self.reply(503, b"{}")
                    return
                if not self.server.reject_compaction:
                    text = fixture_summary()
            result = {"id": "chatcmpl-fix", "object": "chat.completion.chunk", "created": 1,
                      "model": request["model"], "choices": [{"index": 0, "delta": {"role": "assistant",
                      "content": text}, "finish_reason": None}]}
            final = result | {"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                              "usage": {"prompt_tokens": 48, "completion_tokens": 6, "total_tokens": 54}}
            wire = "".join(f"data: {json.dumps(item)}\n\n" for item in (result, final)) + "data: [DONE]\n\n"
        else:
            result = {"candidates": [{"content": {"role": "model", "parts": [{"text": "FIXTURE_AGY"}]},
                                     "finishReason": "STOP", "index": 0}],
                      "usageMetadata": {"promptTokenCount": 12, "candidatesTokenCount": 4, "totalTokenCount": 16}}
            wire = f"data: {json.dumps(result)}\n\n" if "streamGenerateContent" in self.path else json.dumps(result)
        content_type = "text/event-stream" if wire.startswith("data:") else "application/json"
        self.reply(200, wire.encode(), content_type)


class TestProvider(LocalServer):
    def __init__(self):
        super().__init__(Provider)
        self.observations = []
        self.compaction_started, self.release_compaction = Event(), Event()
        self.reject_compaction = False


@contextmanager
def opencode_server(root, executable, provider):
    env = isolated(root)
    subprocess.run(["git", "init", "-q", str(root)], env=env, check=True, timeout=5)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    config = {
        "$schema": "https://opencode.ai/config.json", "model": "fixture/synthetic", "small_model": "fixture/synthetic",
        "providers": {"fixture": {"name": "Fixture", "package": "@opencode/ai/providers/openai-compatible",
                                  "settings": {"baseURL": f"http://127.0.0.1:{provider.server_port}/v1", "apiKey": "synthetic-fixture-only"},
                                  "models": {"synthetic": {"name": "Synthetic"}}}},
        "compaction": {"auto": False}, "snapshot": False,
    }
    (root / "opencode.json").write_text(json.dumps(config))
    output = root / "opencode.log"
    env["TIXOLOGY_OPENCODE_URL"] = f"http://127.0.0.1:{port}"
    request = request_from_environment(env)
    with output.open("w") as log, fixture_child(
            [executable, "serve", "--print-logs", "--log-level", "debug",
             "--hostname", "127.0.0.1", "--port", str(port)],
            cwd=root, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log) as child:
        deadline = monotonic() + 8
        while monotonic() < deadline and child.poll() is None:
            try:
                request("/api/session", timeout=0.5)
                break
            except (RecoveryHold, OSError):
                sleep(.05)
        else:
            raise ValueError(f"local OpenCode did not start: {output.read_text()}")
        yield request, env


def new_opencode(request):
    return OpenCodeSession(request("/api/session", {"title": "Fixture session"})["data"]["id"], request)


def managed_opencode_fixture(root, executable, env):
    """Build the real launch command with a generation-bound local service double."""
    scope = root / "tix-fixture"
    scope.mkdir(mode=0o700)
    binding = scope / "binding.json"
    binary = scope / "tix"
    delivery = scope / "delivered.jsonl"
    bound = {"ticket": "fixture", "project": "fixture", "claim": "a"*64, "generation": "b"*64,
             "signer": "c"*64, "origin": "https://fixture.invalid"}
    binding.write_text(json.dumps(bound))
    binding.chmod(0o600)
    binary.write_text(f"""#!{sys.executable}
from pathlib import Path
import json, sys
args = sys.argv[1:]
while args and args[0] in ('--origin', '--project'):
    args = args[2:]
if args in (['session', 'check'], ['credentials', 'gc']) or args[:2] == ['credentials', 'attach']:
    sys.exit(0)
if args == ['pubkey']:
    print('c' * 64)
    sys.exit(0)
if args == ['trace', 'inspect']:
    result = {{'enabled': False}}
elif args == ['secrets', 'claim-readiness', 'fixture', '--generation', 'b'*64, '--revision', '1']:
    result = {{'status': 'not_required'}}
elif args == ['status', 'fixture']:
    result = {{'id': 'fixture', 'status': 'claimed', 'claimant': 'c'*64, 'generation': 'b'*64}}
elif args[:2] == ['request', 'GET']:
    route = args[2]
    result = {{'project': 'fixture', 'ticket': 'fixture', 'claim_id': 'a'*64, 'revision': 1,
              'pending_revision': None, 'scope_digest': 'd'*64, 'next_cursor': None,
              'rules': ['B3_VERIFIED_INTAKE_1528'], 'project_ontologies': [], 'decisions': [], 'specifications': []}}
    if route.endswith('/revision/1'):
        result['task'] = {{'id': 'fixture'}}
elif args[:2] == ['heartbeat', 'fixture']:
    sys.exit(0)
elif args == ['turn-update', '--stdin']:
    result = json.load(sys.stdin)
    assert result['ticket'] == 'fixture' and result['claim'] == 'a'*64
    with Path({str(delivery)!r}).open('a') as stream:
        print(json.dumps(result), file=stream)
else:
    raise ValueError(args)
print(json.dumps(result))
""")
    binary.chmod(0o700)
    launch_env = env | {"TIXOLOGY_PROFILE": "fixture", "TIXOLOGY_TURN_BINARY": str(binary),
                        "TIXOLOGY_TURN_BINDING": str(binding), "TIXOLOGY_SESSION_SOCKET": str(scope / "unused.sock"),
                        "TIXOLOGY_SESSION_CAPABILITY": "synthetic"}
    command = [sys.executable, str(PLUGIN / "scripts/agent-launch.py"), "--", executable,
               "--managed-http", "--follow-up", "B3_MANAGED_FOLLOWUP_0bb6", "B3_MANAGED_INITIAL_3629"]
    return command, launch_env, delivery


def managed_opencode_smoke(root, executable, env):
    command, launch_env, delivery = managed_opencode_fixture(root, executable, env)
    result = run_lane(command, root, launch_env, delivery.parent, "managed", timeout=50)
    events = [json.loads(line) for line in result.splitlines()]
    assert len(events) == 1 and events[0]["event"] == "opencode_compaction_acknowledged"
    stops = [json.loads(line) for line in delivery.read_text().splitlines()]
    assert len(stops) == 2 and len({item["turn_id"] for item in stops}) == 2
    assert all(item["turn_id"].startswith("opencode:msg_") for item in stops)
    return len(stops)


def qualify_opencode(executable):
    started = monotonic()
    with tempfile.TemporaryDirectory(prefix="tix-open-", dir="/tmp") as tmp, TestProvider() as provider, provider.running():
        root = Path(tmp).resolve()
        with opencode_server(root, executable, provider) as (request, env):
            session = new_opencode(request)
            stop = session.prompt(INITIAL)
            completed, errors = [], []

            def continue_turn():
                try:
                    acknowledged = session.compact(stop)
                    session.prompt(FOLLOW_UP)
                    completed.append(acknowledged)
                except Exception as error:
                    errors.append(error)

            worker = Thread(target=continue_turn)
            worker.start()
            try:
                if not provider.compaction_started.wait(10):
                    raise ValueError("native compaction did not reach the local provider")
                assert not any(FOLLOW_UP in json.dumps(body) for _, body in provider.observations)
                assert not completed
            finally:
                provider.release_compaction.set()
                worker.join(35)
            if errors:
                raise errors[0]
            assert not worker.is_alive() and len(completed) == 1
            assert FOLLOW_UP in json.dumps(provider.observations[-1][1])
            assert SUMMARY in json.dumps(provider.observations[-1][1])
            # A malformed native summary must produce the exact failed item,
            # leaving the old session unable to accept a follow-up.
            failed = new_opencode(request)
            failed_stop = failed.prompt(INITIAL)
            provider.reject_compaction = True
            try:
                failed.compact(failed_stop)
            except RecoveryHold as error:
                assert "rejected the exact compaction request" in str(error), str(error)
            else:
                raise AssertionError("malformed OpenCode compaction was acknowledged")
            previous = len(provider.observations)
            try:
                failed.prompt(FOLLOW_UP)
            except RecoveryHold:
                assert len(provider.observations) == previous
            else:
                raise AssertionError("held OpenCode session admitted another prompt")
            failed.interrupt()
            alternate = new_opencode(request)
            alternate.prompt(FRESH)
            fresh = json.dumps(provider.observations[-1][1])
            assert alternate.session != failed.session and FRESH in fresh and INITIAL not in fresh
            provider.reject_compaction = False
            managed_stops = managed_opencode_smoke(root, executable, env)
            assert any("B3_VERIFIED_INTAKE_1528" in json.dumps(body) for _, body in provider.observations)
            return {"host": executable_version(executable, root), "requests": len(provider.observations),
                    "compaction": "acknowledged_exact_request", "negative": "held_then_fresh_session", "managed_fixture_stop_receipts": managed_stops,
                    "wall_ms": round((monotonic() - started) * 1000)}


def executable_version(executable, root):
    return subprocess.check_output([executable, "--version"], cwd=root,
                                   env=isolated(root), timeout=5, text=True).strip()


def qualify_agy(executable):
    started = monotonic()
    with tempfile.TemporaryDirectory(prefix="other-host-agy-") as tmp, TestProvider() as provider, provider.running():
        root = Path(tmp).resolve()
        env = isolated(root) | {"GOOGLE_GEMINI_BASE_URL": f"http://127.0.0.1:{provider.server_port}",
                                "GEMINI_API_KEY": "synthetic-fixture-only"}
        capture = root / "capture.py"
        events = root / "events.jsonl"
        capture.write_text(
            "import json, sys\nfrom pathlib import Path\n"
            "event = json.load(sys.stdin)\n"
            f"with Path({str(events)!r}).open('a') as stream: print(json.dumps(event), file=stream)\n"
            "continuing = not event.get('continuationActive') and 'CONTINUE_FIXTURE' in event.get('lastUserInput', '')\n"
            "print(json.dumps({'decision': 'continue', 'reason': 'Synthetic follow-up'} if continuing else {}))\n"
        )
        hooks = root / ".gemini/config/hooks.json"
        hooks.parent.mkdir(parents=True)
        import shlex
        hooks.write_text(json.dumps({"lifecycle-fixture": {"Stop": [{"type": "command",
                          "command": f"{shlex.quote(sys.executable)} {shlex.quote(str(capture))}", "timeout": 5}]}}))
        command = [executable, "--settings", '{"modelProvider":"gemini"}', "--print-timeout", "8s",
                   "--output-format", "json", "--print"]
        initial = json.loads(run_lane([*command, "CONTINUE_FIXTURE"], root, env, root, "agy", timeout=15))
        fresh = json.loads(run_lane([*command, FRESH], root, env, root, "agy-fresh", timeout=15))
        stops = [json.loads(line) for line in events.read_text().splitlines()]
        assert len(stops) == 3, [(item.get("executionNum"), item.get("continuationActive")) for item in stops]
        first, continuation, terminal = stops
        assert first["executionNum"] == 0 and first["continuationActive"] is False
        assert continuation["executionNum"] == 1 and continuation["continuationActive"] is True
        assert continuation["conversationId"] == initial["conversation_id"]
        assert first["conversationId"] != terminal["conversationId"] == fresh["conversation_id"]
        spec = importlib.util.spec_from_file_location("turn_update", PLUGIN / "scripts/turn-update.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        assert module.host_turn(continuation, managed=True) is None
        assert module.host_turn(terminal, managed=True) is not None, {
            key: terminal.get(key) for key in ("executionNum", "continuationActive", "rootConversationId",
                                              "conversationId", "terminationReason", "fullyIdle")
        }
        assert FRESH in json.dumps(provider.observations[-1][1])
        assert "CONTINUE_FIXTURE" not in json.dumps(provider.observations[-1][1])
        return {"host": f"Antigravity {executable_version(executable, root)}",
                "requests": len(provider.observations), "continuation_ignored": True,
                "next_session": "fresh", "native_live_reset": "held_unavailable",
                "wall_ms": round((monotonic() - started) * 1000)}


if __name__ == "__main__":
    import argparse
    import shutil

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("opencode", "agy"))
    options = parser.parse_args()
    executable = shutil.which(options.host)
    if executable is None:
        raise SystemExit(f"{options.host} is required")
    print(json.dumps((qualify_opencode if options.host == "opencode" else qualify_agy)(executable)))
