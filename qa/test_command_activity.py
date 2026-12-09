"""Check the Codex JSONL command collector with private synthetic data."""

from contextlib import ExitStack, contextmanager, nullcontext, redirect_stderr
import importlib.util
from http.server import ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest.mock import Mock, patch

from codex_delivery_probe import Handler as FixtureResponses

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "integrations/agent-turn/scripts"))
from command_activity import Capture, DEBUG, MAX_ITEMS, MAX_LINE, PipeReader, enabled


def line(identifier, *, event="item.completed", status="completed", exit_code=0, **extra):
    return json.dumps({"type": event, "item": {
        "type": "command_execution", "id": identifier, "status": status,
        "command": "/bin/zsh -lc 'git -c http.extraHeader=private-value'",
        "exit_code": exit_code, **extra, "aggregated_output": "private-output",
        "environment": {"SECRET": "private-environment"},
    }}).encode() + b"\n"


class CommandActivity(unittest.TestCase):
    def test_debug_and_supported_invocation_required(self):
        args = ["codex", "exec", "--json", "prompt"]
        self.assertFalse(enabled(args, {}))
        self.assertTrue(enabled(args, {DEBUG: "1"}))
        self.assertFalse(enabled(["codex", "exec", "--", "--json"], {DEBUG: "1"}))
        self.assertFalse(enabled(["codex", "--json"], {DEBUG: "1"}))
        self.assertFalse(enabled(["claude", *args[1:]], {DEBUG: "1"}))
        self.assertFalse(enabled(["codex", "exec", "-c", "--json", "prompt"], {DEBUG: "1"}))

    def test_replay_host_starts_with_private_codex_home(self):
        class HomeChecked(Exception):
            pass

        def check_home(*args, env, **kwargs):
            home = Path(env["CODEX_HOME"])
            self.assertTrue(home.is_dir())
            self.assertEqual(home.stat().st_mode & 0o777, 0o700)
            raise HomeChecked

        with tempfile.TemporaryDirectory() as temp, patch.object(
            subprocess, "Popen", side_effect=check_home
        ), self.assertRaises(HomeChecked):
            collect_live(Mock(), "run", Path(temp), ROOT / "integrations/agent-turn")

    def test_stream_relay_redaction_outcomes_and_gaps(self):
        failed = line("failed", status="failed", exit_code=7)
        raw = (line("started", event="item.started") + line("ok") + failed + failed
               + line("signal", status="failed", exit_code=None, signal=15)
               + line("unknown", status="failed", exit_code=-1)
               + line("declined", status="declined", exit_code=None)
               + b"x" * (MAX_LINE + 1) + b"\n" + line("after", exit_code=143))
        outbox, output = Mock(), io.BytesIO()
        capture = Capture(outbox, "original-run", io.BytesIO(raw), output, clock=lambda: 123456)
        capture.thread.start()
        self.assertTrue(capture.close())
        self.assertEqual(output.getvalue(), raw)
        events = []
        for call in outbox.record.call_args_list:
            run, batch, now = call.args
            self.assertEqual((run, now), ("original-run", 123))
            events.extend(batch)
        commands = [payload for kind, payload in events if kind == "command_execution"]
        self.assertEqual(commands, [
            {"command": "git [redacted]", "completed_at_ms": 123456, **outcome}
            for outcome in ({"exit_code": 0}, {"exit_code": 7}, {"signal": 15}, {"exit_code": 143})
        ])
        self.assertEqual([payload["count"] for kind, payload in events if kind == "coverage_gap"], [2])
        self.assertNotIn("private-", repr(events))

    def test_write_failure_preserves_host_stream_and_records_gap(self):
        raw = line("ok")
        outbox, output = Mock(), io.BytesIO()
        outbox.record.side_effect = [False, True]
        capture = Capture(outbox, "original-run", io.BytesIO(raw), output, clock=lambda: 1000)
        capture.thread.start()
        self.assertTrue(capture.close())
        self.assertEqual(output.getvalue(), raw)
        self.assertEqual(outbox.record.call_args.args[1][0][0], "coverage_gap")

    def test_final_command_without_newline_is_captured(self):
        raw = line("last").rstrip(b"\n")
        outbox, output = Mock(), io.BytesIO()
        capture = Capture(outbox, "run", io.BytesIO(raw), output, clock=lambda: 1000)
        capture.thread.start()
        self.assertTrue(capture.close())
        self.assertEqual(output.getvalue(), raw)
        self.assertEqual(outbox.record.call_args.args[1], [
            ("command_execution", {"command": "git [redacted]", "completed_at_ms": 1000,
                                   "exit_code": 0}),
        ])

    def test_broken_pipe_counts_each_missed_item_once_at_its_observation_time(self):
        raw = (line("first") + line("second") + line("second")
               + line("started", event="item.started") + line("third").rstrip(b"\n"))
        read_fd, write_fd = os.pipe()
        os.close(read_fd)
        outbox = Mock()
        times = iter([1000, 2000, 4000])
        with os.fdopen(write_fd, "wb", buffering=0) as output:
            capture = Capture(outbox, "run", io.BytesIO(raw), output, clock=lambda: next(times))
            capture.thread.start()
            self.assertTrue(capture.close())
        self.assertEqual([call.args[1][0] for call in outbox.record.call_args_list], [
            ("command_execution", {"command": "git [redacted]", "completed_at_ms": 1000,
                                   "exit_code": 0}),
            ("coverage_gap", {"reason": "unavailable", "count": 2, "from": 2, "to": 4}),
        ])

    def test_shutdown_drains_commands_when_the_stdout_pipe_is_full(self):
        read_fd, write_fd = os.pipe()
        self.addCleanup(os.close, read_fd)
        persisting = threading.Event()
        outbox = Mock()

        def record(_run, _events, _now):
            persisting.set()
            return True

        outbox.record.side_effect = record
        with os.fdopen(write_fd, "wb", buffering=0) as output:
            os.set_blocking(write_fd, False)
            with self.assertRaises(BlockingIOError):
                while True:
                    os.write(write_fd, b"x" * 512)
            os.set_blocking(write_fd, True)
            raw = line("kept") + line("missed") + line("last")
            ticks = iter([1000, 2000, 3000])
            capture = Capture(outbox, "run", io.BytesIO(raw), output, clock=lambda: next(ticks))
            capture.thread.start()
            self.assertTrue(persisting.wait(5))
            join = capture.thread.join
            try:
                with patch.object(capture.thread, "join", side_effect=lambda timeout=None: join(
                    0 if timeout is not None else 5
                )):
                    self.assertTrue(capture.close())
            finally:
                # Free the pipe even when a regression leaves the writer blocked.
                os.set_blocking(read_fd, False)
                while True:
                    try:
                        if not os.read(read_fd, 65536):
                            break
                    except BlockingIOError:
                        break
                join(5)
        self.assertEqual(outbox.record.call_args.args[1], [
            ("coverage_gap", {"reason": "unavailable", "count": 2, "from": 2, "to": 3}),
        ])

    def test_shutdown_can_stop_even_if_an_inherited_stdout_remains_readable(self):
        stopped = threading.Event()
        stopped.set()
        read_fd, write_fd = os.pipe()
        with os.fdopen(read_fd, "rb") as pipe, os.fdopen(write_fd, "wb", buffering=0) as writer:
            writer.write(b"ab")
            reader = PipeReader(pipe.fileno(), stopped)
            buffer = bytearray(1)
            with patch("command_activity.time.monotonic", side_effect=[10, 13]):
                self.assertEqual(reader.readinto(buffer), 1)
                self.assertEqual(buffer, b"a")
                with self.assertRaises(TimeoutError):
                    reader.readinto(buffer)

    def test_slow_persistence_finishes_before_gap_and_exit_and_replays_same_receipt(self):
        from activity import Outbox

        class SlowOutbox(Outbox):
            def record(self, run, events, now):
                if events[0][0] == "command_execution":
                    persisting.set()
                    if not release.wait(5):
                        raise TimeoutError("test did not release the SQLite write")
                return super().record(run, events, now)

        target = ("https://example.invalid", "b" * 64, "fixture")
        persisting, release, waiting = (threading.Event() for _ in range(3))
        with tempfile.TemporaryDirectory() as directory:
            outbox = SlowOutbox(Path(directory) / "outbox", "a" * 32)
            run = outbox.begin(*target, "task", "c" * 64, "codex", now=1)
            raw = line("kept") + line("missed") + line("missed") + line("last")
            ticks = iter([1000, 2000, 3000])
            capture = Capture(outbox, run, io.BytesIO(raw), io.BytesIO(), clock=lambda: next(ticks))
            capture.thread.start()
            self.assertTrue(persisting.wait(5))
            join = capture.thread.join

            def cross_deadline(timeout=None):
                if timeout is not None:
                    join(0)
                else:
                    waiting.set()
                    join()

            closed = []

            def finish():
                closed.append(capture.close())
                outbox.end(run, "success", now=4)

            with patch.object(capture.thread, "join", side_effect=cross_deadline):
                launcher = threading.Thread(target=finish)
                launcher.start()
                try:
                    self.assertTrue(capture.stopped.wait(5))
                    self.assertTrue(waiting.wait(5))
                    self.assertEqual(outbox.timeline(run)["outcome"], "unknown")
                finally:
                    release.set()
                    launcher.join(5)
            self.assertEqual(closed, [True])
            received = []

            def send(_route, body):
                if "events" in body:
                    event, = body["events"]
                    received.append(event)
                    if event["type"] == "coverage_gap" and received.count(event) == 1:
                        return "pending", "transport_unavailable"
                return "accepted", None

            self.assertFalse(outbox.flush(*target, send))
            self.assertTrue(Outbox(outbox.path.parent, outbox.worktree).flush(*target, send))
            self.assertEqual([event["type"] for event in received],
                             ["run_start", "command_execution", "coverage_gap", "coverage_gap", "run_end"])
            self.assertEqual(received[2], received[3])
            self.assertEqual(received[2]["payload"],
                             {"reason": "unavailable", "count": 2, "from": 2, "to": 3})

    def test_overlapping_stdout_and_database_failures_count_items_once(self):
        from activity import Outbox

        class ContendedOutbox(Outbox):
            def record(self, run, events, now):
                attempts.append(events[0][0])
                try:
                    return super().record(run, events, now)
                except sqlite3.OperationalError:
                    if events[0][0] == "coverage_gap":
                        lock.rollback()
                    raise

        with tempfile.TemporaryDirectory() as directory:
            outbox = ContendedOutbox(Path(directory) / "outbox", "a" * 32)
            run = outbox.begin("https://example.invalid", "b" * 64, "fixture",
                               "task", "c" * 64, "codex", now=1)
            lock = sqlite3.connect(outbox.path)
            self.addCleanup(lock.close)
            lock.execute("BEGIN IMMEDIATE")
            attempts = []
            read_fd, write_fd = os.pipe()
            os.close(read_fd)
            raw = line("lost") + line("lost") + line("later")
            ticks = iter([1000, 3000])
            with os.fdopen(write_fd, "wb", buffering=0) as output:
                capture = Capture(outbox, run, io.BytesIO(raw), output, clock=lambda: next(ticks))
                capture.thread.start()
                self.assertTrue(capture.close())
                self.assertTrue(capture.close())
            self.assertEqual(attempts, ["command_execution", "coverage_gap", "coverage_gap"])
            with outbox.database() as db:
                body, = db.execute("SELECT body FROM queue WHERE kind = 'coverage_gap'").fetchone()
            self.assertEqual(json.loads(body)["events"][0]["payload"],
                             {"reason": "unavailable", "count": 2, "from": 1, "to": 3})

    def test_launcher_leaves_outcome_unknown_when_the_gap_cannot_be_saved(self):
        spec = importlib.util.spec_from_file_location(
            "command_fixture_launcher", ROOT / "integrations" / "agent-turn" / "scripts" / "agent-launch.py",
        )
        launcher = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(launcher)
        binding = {"ticket": "fixture"}
        env = {"TIXOLOGY_TURN_BINDING": "/fixture/binding", DEBUG: "1"}
        command = ["codex", "exec", "--json", "fixture"]
        activity, capture, heartbeat, child = (Mock() for _ in range(4))
        capture.close.return_value = False
        heartbeat.wait.return_value = child.poll.return_value = 0
        calls = Mock()
        calls.attach_mock(capture.close, "close")
        calls.attach_mock(activity.finish, "finish")
        with ExitStack() as patches, redirect_stderr(io.StringIO()):
            for name, value in {
                "read_binding": binding, "begin_host": activity, "LeaseHeartbeat": heartbeat,
                "CommandCapture": capture, "load_handoff": None, "require_startup": None,
                "subprocess.Popen": child, "subprocess.run": Mock(returncode=0),
                "signal.signal": None,
            }.items():
                owner, _, attribute = name.rpartition(".")
                patches.enter_context(patch.object(
                    getattr(launcher, owner) if owner else launcher, attribute, return_value=value,
                ))
            self.assertEqual(launcher.launch(
                "/fixture/tix", "--attached-host", command, env, activity_host=command, binding=binding,
            ), 0)
        self.assertEqual([(call[0], call.args) for call in calls.mock_calls],
                         [("close", ()), ("finish", (None,))])
        self.assertFalse(activity.capture_gaps_enqueued)


@contextmanager
def codex_fixture(ready=lambda: True):
    commands = [
        "git --version; printf private-output; exit 7",
        "kill -TERM $$",
        "git --version",
    ]

    class Responses(FixtureResponses):
        calls = 0

        def do_POST(self):
            if self.headers.get("Authorization") or self.path != "/v1/responses":
                self.send_error(403)
                return
            self.rfile.read(int(self.headers["Content-Length"]))
            attempt = type(self).calls
            type(self).calls += 1
            if attempt == 0 and not ready():
                self.send_error(504)
                return
            if attempt < len(commands):
                item = {"type": "function_call", "id": f"fc_{attempt}", "call_id": f"call_{attempt}",
                        "name": "exec_command", "status": "completed",
                        "arguments": json.dumps({"cmd": commands[attempt]})}
            else:
                item = {"type": "message", "id": "done", "role": "assistant", "status": "completed",
                        "content": [{"type": "output_text", "text": "Done.", "annotations": []}]}
            self.respond(f"resp_{attempt}", item)

    with ThreadingHTTPServer(("127.0.0.1", 0), Responses) as server:
        serving = threading.Thread(target=server.serve_forever, daemon=True)
        serving.start()
        try:
            # The local fixture supplies all commands, including on hosts without a
            # nested sandbox. The last argument is the prompt.
            yield ["codex", "exec", "--ephemeral", "--json", "--skip-git-repo-check", "--sandbox",
                   "danger-full-access", "-c", 'model_provider="fixture"', "-c", 'model="gpt-5.4"',
                   "-c", 'model_providers.fixture.name="fixture"',
                   "-c", f'model_providers.fixture.base_url="http://127.0.0.1:{server.server_port}/v1"',
                   "-c", "model_providers.fixture.request_max_retries=0",
                   "-c", "model_providers.fixture.stream_max_retries=0",
                   "-c", 'analytics.enabled=false', "-c", 'check_for_update_on_startup=false',
                   "Run the three fixture commands."]
        finally:
            server.shutdown()
            serving.join()


def assert_codex_events(raw):
    events = [json.loads(row) for row in raw.splitlines()]
    items = [event["item"] for event in events if event["type"] == "item.completed"
             and event["item"]["type"] == "command_execution"]
    assert [item["exit_code"] for item in items] == [7, 143, 0], items
    assert "private-output" in items[0]["aggregated_output"]
    assert events[-1]["type"] == "turn.completed", events[-1]


def collect_live(outbox, run, root, plugin):
    """Feed real Codex JSONL to the collector for signed replay and fencing tests."""
    collector = plugin / "scripts/command_activity.py"
    installed = types.ModuleType("installed_collector")
    exec(compile(collector.read_bytes(), str(collector), "exec"), installed.__dict__)
    env = {"PATH": os.environ["PATH"], "CODEX_HOME": str(root / "codex-replay"), "HOME": str(root),
           DEBUG: "1"}
    Path(env["CODEX_HOME"]).mkdir(mode=0o700)
    with codex_fixture() as args, subprocess.Popen(
        args, env=env, cwd=root, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ) as host:
        assert installed.enabled(args, env)
        output = io.BytesIO()
        capture = installed.Capture(outbox, run, host.stdout, output)
        capture.thread.start()
        try:
            assert host.wait(timeout=30) == 0, "fixture Codex failed"
            assert capture.close()
        finally:
            if host.poll() is None:
                host.kill()
                host.wait()
    assert_codex_events(output.getvalue())


def install_launcher_plugin(root):
    env = {"PATH": os.environ["PATH"], "HOME": str(root), "CODEX_HOME": str(root / "codex-home"),
           "XDG_CONFIG_HOME": str(root / "config"), "XDG_STATE_HOME": str(root / "state"),
           "XDG_CACHE_HOME": str(root / "cache")}
    root.mkdir(mode=0o700)
    Path(env["CODEX_HOME"]).mkdir(mode=0o700)
    subprocess.run(["codex", "plugin", "marketplace", "add", ROOT],
                   cwd=root, env=env, check=True, capture_output=True, timeout=15)
    installed = json.loads(subprocess.check_output(
        ["codex", "plugin", "add", "agent-turn@tixology", "--json"], cwd=root, env=env, timeout=15,
    ))
    plugin = Path(installed["installedPath"])
    subprocess.run(["diff", "-qr", "-x", "__pycache__", ROOT / "integrations" / "agent-turn", plugin],
                   check=True, timeout=15)
    return plugin, env["CODEX_HOME"]


def launch_live(binary, root, origin, project, invoke):
    """Run the installed launcher and real signed CLI around genuine Codex JSONL."""
    from macos_keychain import fixture_keychain, require_isolated_vm

    if sys.platform == "darwin":
        require_isolated_vm()
    elif not sys.platform.startswith("linux") or not all(
        shutil.which(program) for program in ("dbus-run-session", "gnome-keyring-daemon")
    ):
        raise RuntimeError("the installed launcher fixture requires a disposable Linux Secret Service "
                           "or an isolated macOS VM")
    plugin, codex_home = install_launcher_plugin(root / "installation")
    real_codex = shutil.which("codex")
    assert real_codex, "real Codex is required for the installed launcher fixture"
    tap = root / "bin" / "codex"
    tap.parent.mkdir()
    # Preserve the attached PID while storing an independent copy of host stdout.
    tap.write_text('#!/bin/bash\nexec "$FIXTURE_CODEX" "$@" > >(/usr/bin/tee "$FIXTURE_HOST_STDOUT")\n')
    tap.chmod(0o700)
    for mode, debug in (("on", "1"), ("off", None), ("empty", "")):
        started = time.perf_counter()
        fixture_project = f"{project}-{mode}"
        task = "launcher"
        case = root / mode
        case.mkdir(mode=0o700)
        runtime = case / "runtime"
        runtime.mkdir(mode=0o700)
        env = {
            "PATH": os.pathsep.join([str(tap.parent), os.environ["PATH"]]),
            "HOME": str(case), "CODEX_HOME": codex_home, "XDG_RUNTIME_DIR": str(runtime),
            "XDG_CONFIG_HOME": str(case / "config"), "XDG_STATE_HOME": str(case / "state"),
            "XDG_CACHE_HOME": str(case / "cache"),
            "TIXOLOGY_PROFILE": "command-fixture",
            "TIXOLOGY_ORIGIN": origin, "TIXOLOGY_PROJECT": fixture_project,
            "FIXTURE_CODEX": real_codex, "FIXTURE_HOST_STDOUT": str(case / "host.jsonl"),
        }
        if debug is not None:
            env[DEBUG] = debug
        repo = case / "checkout"
        subprocess.run(["git", "init", "-q", repo], env=env, check=True)
        signer = subprocess.check_output(
            [binary, "pubkey"], cwd=repo,
            env={k: v for k, v in env.items() if k != "TIXOLOGY_PROFILE"} | {"TIXOLOGY_SECRET_KEY": f"{2:064x}"},
            text=True,
        ).strip()

        def call(*args, **options):
            return invoke(*args, target=fixture_project, **options)

        call("bootstrap")
        call("request", "POST", "/nodes", body=dict(id=task, path=f"/task/{task}/", title="Launcher fixture"))
        call("request", "POST", "/grants", body=dict(
            id="reporter", parent_id="root-task", recipient=signer, branch=f"/task/{task}/",
            actions=["read", "claim"],
        ))
        binding = case / "binding.json"
        receipt = case / "binding.json.exit.json"

        def heartbeat_confirmed():
            deadline = time.monotonic() + 12
            while time.monotonic() < deadline:
                if receipt.exists() and json.loads(receipt.read_bytes())["renewal"] == "confirmed":
                    return True
                time.sleep(0.05)
            return False

        macos = sys.platform == "darwin"
        storage = fixture_keychain(case) if macos else nullcontext({})
        with storage as keychain_env, codex_fixture(heartbeat_confirmed) as args:
            args.insert(2, "--dangerously-bypass-hook-trust")
            session = [binary, "session", "run", *(["--no-prompt"] if macos else []), "--"]
            launcher = [
                "/bin/bash", "-ec",
                '"$TIXOLOGY_TURN_BINARY" claim-next --lease-seconds 300 --turn-binding "$1" >/dev/null\n'
                'export TIXOLOGY_TURN_BINDING="$1"\nshift\nexec "$@"',
                "claim-launch", binding, sys.executable, plugin / "scripts/agent-launch.py", "--", *args,
            ]
            # Import a synthetic key in the private store. The claim lease stays
            # in the signing broker for the attached host.
            unlock = "" if macos else "printf disposable | gnome-keyring-daemon --unlock --components=secrets >/dev/null\n"
            result = subprocess.run(
                [*([] if macos else ["dbus-run-session", "--"]), "/bin/bash", "-ec",
                 unlock + 'printf "%064d\\n" 2 | "$1" key import >/dev/null\nexec "$@"',
                 "private-session", *session, *launcher],
                cwd=repo, env=env | keychain_env, stdin=subprocess.DEVNULL, capture_output=True, timeout=60,
            )
        assert result.returncode == 0, result.stderr.decode(errors="replace")
        assert result.stdout == (case / "host.jsonl").read_bytes()
        assert_codex_events(result.stdout)
        generation = json.loads(binding.read_bytes())["generation"]
        observed = json.loads(receipt.read_bytes())
        assert (observed["state"], observed["renewal"], observed["exit_status"]) == (
            "review_required", "confirmed", 0,
        ), observed
        actions = call("actions", "list", task)["actions"]
        kinds = [row["type"] for row in actions]
        assert kinds[0] == "run_start" and kinds[-1] == "run_end", kinds
        command_events = [row for row in actions if row["type"] == "command_execution"]
        graph = call("request", "GET", f"/tasks/{task}/command-executions")["graph"]["@graph"]
        if debug == "1":
            assert [row["payload"]["exit_code"] for row in command_events] == [7, 143, 0]
            assert {row["exit_code"]: row["command"] for row in graph} == {
                7: "git [redacted]", 143: "[redacted]", 0: "git [redacted]",
            }, graph
            assert len(graph) == len({row["event_id"] for row in graph}) == 3
            assert {row["run_id"] for row in graph} == {command_events[0]["binding"]["run_id"]}
            assert {row["event_id"] for row in graph} == {row["event_id"] for row in command_events}
            assert {row["generation"] for row in graph} == {generation}
        else:
            assert command_events == [] and graph == []
        outboxes = list((case / "state" / "tixology" / "action-outbox").glob("*.sqlite3"))
        assert len(outboxes) == 1 and b"private-output" not in outboxes[0].read_bytes()
        print(f"Installed Codex launcher, collection {mode}: {len(graph)} signed commands, "
              f"{len(result.stdout)} exact stdout bytes, {time.perf_counter() - started:.3f}s", flush=True)


def profile():
    from activity import Outbox
    raw = b"".join(line(str(i)) for i in range(MAX_ITEMS + 1))
    with tempfile.TemporaryDirectory(prefix="tix-command-profile-") as root:
        outbox = Outbox(Path(root) / "outbox", "a" * 32)
        run = outbox.begin("https://example.invalid", "b" * 64, "fixture", "task",
                           "c" * 64, "codex")
        output = io.BytesIO()
        start = time.perf_counter()
        capture = Capture(outbox, run, io.BytesIO(raw), output)
        capture.thread.start()
        capture.thread.join()
        assert capture.close()
        elapsed = time.perf_counter() - start
        assert capture.complete and capture.missing == 1 and output.getvalue() == raw
        assert len(outbox.deliveries(run)) == MAX_ITEMS + 3
        print(f"{MAX_ITEMS} commands and one coverage gap in {elapsed:.3f}s, "
              f"{len(raw)} input bytes, {outbox.path.stat().st_size} SQLite bytes")


if __name__ == "__main__":
    if sys.argv[1:] == ["--profile"]:
        profile()
    else:
        unittest.main()
