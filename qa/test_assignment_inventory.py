"""Characterize the registered hook entry points with synthetic host events."""

import json
import os
from pathlib import Path
import runpy
import select
import shlex
import socket
import sqlite3
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
INVENTORY = ROOT / "crates/workflow/operating-inventory.md"
PLUGIN = ROOT / "integrations/agent-turn"

# The same manifest ships for Codex and Claude. Antigravity consumes its root manifest.
MANIFESTS = (
    ("codex", "hooks/hooks.json", "hooks"),
    ("claude", "hooks/hooks.json", "hooks"),
    ("agy", "hooks.json", "tixology-turn"),
)


def hook_commands():
    for host, manifest, group in MANIFESTS:
        for event, entries in json.loads((PLUGIN / manifest).read_text())[group].items():
            for entry in entries:
                for hook in entry.get("hooks", [entry]):
                    words = shlex.split(hook["command"])
                    if words[0] == "python3":
                        words.pop(0)
                    script = Path(words.pop(0)).name
                    yield host, event, script, words


def protect_fixture(root, managed):
    """Deny project access for ordinary hooks and external effects for all hooks."""
    rendezvous = os.environ.pop("TEST_ASSIGNMENT_RENDEZVOUS", "")

    def deny(kind):
        print(f"denied {kind}", file=sys.stderr)
        raise PermissionError(kind)

    def fixture_path(path):
        return isinstance(path, (str, bytes, os.PathLike)) and Path(
            os.path.abspath(os.fsdecode(path))
        ).is_relative_to(root)

    def guard(event, args):
        nonlocal rendezvous
        if rendezvous and event == "open" and args[0] == str(root / "binding.json"):
            ready, proceed = map(int, rendezvous.split(","))
            rendezvous = ""
            os.write(ready, b"1")
            os.close(ready)
            if os.read(proceed, 1) != b"1":
                deny("managed rendezvous")
            os.close(proceed)
        if event.startswith("socket."):
            deny("network")
        if event in ("subprocess.Popen", "os.exec", "os.posix_spawn", "os.system"):
            if not managed or args[0] != str(root / "tix"):
                deny("process or signer")
        if managed:
            return
        if event == "sqlite3.connect":
            deny("project database")
        if event == "open":
            path, _, flags = args
            if path != os.devnull and not isinstance(path, int) and flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT):
                deny("prompt or trace write")
            if fixture_path(path):
                deny("project read")
        if event in ("os.listdir", "os.scandir", "os.chdir") and fixture_path(args[0]):
            deny("project metadata")
        if event in ("os.mkdir", "os.remove", "os.rename", "os.rmdir", "os.utime", "os.chmod"):
            deny("file mutation")

    def guarded_metadata(inspect):
        def check(path, *args, **kwargs):
            if fixture_path(path):
                deny("project metadata")
            return inspect(path, *args, **kwargs)
        return check

    sys.addaudithook(guard)
    if not managed:
        # CPython does not emit audit events for stat and lstat.
        os.stat = guarded_metadata(os.stat)
        os.lstat = guarded_metadata(os.lstat)


def fixture_child(mode, root, target, *args):
    path = Path(target) if mode == "probe" else PLUGIN / "scripts" / target
    protect_fixture(Path(root), mode == "managed")
    if mode == "probe":
        probes = {
            "read": path.read_bytes,
            "metadata": path.stat,
            "write": lambda: path.write_text("unexpected"),
            "sqlite": lambda: sqlite3.connect(path),
            "network": socket.socket,
            "signer": lambda: subprocess.run([path], check=True),
        }
        probes[args[0]]()
    else:
        sys.path.insert(0, str(path.parent))
        sys.argv = [str(path), *args]
        runpy.run_path(str(path), run_name="__main__")


class AssignmentInventory(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="tix-assignment-inventory-")
        self.addCleanup(directory.cleanup)
        self.state = Path(directory.name).resolve()
        self.binding = self.state / "binding.json"
        self.context = self.state / "context.json"
        self.transcript = self.state / "transcript.jsonl"
        self.binary = self.state / "tix"
        self.calls = self.state / "calls.jsonl"
        self.env = {
            "HOME": str(self.state),
            "PATH": os.defpath,
            "TIXOLOGY_TURN_BINARY": str(self.binary),
        }
        self.binding.write_text(json.dumps({
            "project": "fixture-project", "ticket": "fixture-ticket", "claim": "c" * 64,
            "generation": "a" * 64, "signer": "b" * 64, "origin": "https://fixture.invalid",
        }))
        self.binding.chmod(0o600)
        self.context.write_text(json.dumps({
            "task": {"id": "fixture-ticket"}, "revision": 1, "context": {},
            "intake": {"project_ontologies": [], "decisions": []},
        }))
        self.transcript.write_text(
            '{"type":"USER_INPUT","step_index":0,"created_at":"2026-12-13T00:00:00Z"}\n'
        )
        self.binary.write_text(
            f"#!{sys.executable} -B\n"
            "import json, sys\n"
            "from pathlib import Path\n"
            "args = sys.argv[1:]\n"
            "with Path(__file__).with_name('calls.jsonl').open('a') as log:\n"
            "    print(json.dumps(args), file=log)\n"
            "if args[:1] == ['comments']:\n"
            "    print(json.dumps(dict(cursor=1, updates=[dict(kind='comment')])))\n"
            "elif args[:1] == ['turn-update']:\n"
            "    assert json.load(sys.stdin)['ticket'] == 'fixture-ticket'\n"
            "else:\n"
            "    assert args[:3] == ['--project', 'fixture-project', 'trace'], args\n"
        )
        self.binary.chmod(0o700)

    def command(self, mode, script, args):
        return [sys.executable, "-B", __file__, "--fixture", mode, self.state, script, *args]

    def invoke(self, mode, script, *args, event=None, **env):
        return subprocess.run(
            self.command(mode, script, args),
            env={**self.env, **env}, cwd=self.state, input=json.dumps(event), text=True,
            capture_output=True, timeout=10,
        )

    def invoke_pair(self, script, args, event, **env):
        ready_read, ready_write = os.pipe()
        release_read, release_write = os.pipe()
        with (os.fdopen(ready_read, "rb") as ready, os.fdopen(ready_write, "wb") as signal,
              os.fdopen(release_read, "rb") as wait, os.fdopen(release_write, "wb") as release):
            descriptors = (signal.fileno(), wait.fileno())
            with subprocess.Popen(
                self.command("managed", script, args), cwd=self.state, text=True,
                env={**self.env, **env, "TEST_ASSIGNMENT_RENDEZVOUS": f"{descriptors[0]},{descriptors[1]}"},
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, pass_fds=descriptors,
            ) as managed:
                try:
                    signal.close()
                    wait.close()
                    with managed.stdin as event_stream:
                        json.dump(event, event_stream)
                    managed.stdin = None
                    readable, _, _ = select.select([ready], [], [], 10)
                    self.assertTrue(readable, "managed hook did not reach the binding")
                    self.assertEqual(ready.read(1), b"1", "managed hook exited before reaching the binding")
                    self.assertIsNone(managed.poll())
                    before = {path.name: path.read_bytes() for path in self.state.iterdir()}
                    ordinary = self.invoke("ordinary", script, *args, event=event, TIX_CODE_INDEX_DIRTY="1")
                    self.assertEqual((ordinary.returncode, ordinary.stderr), (0, ""))
                    self.assertEqual(json.loads(ordinary.stdout), {})
                    self.assertEqual(before, {path.name: path.read_bytes() for path in self.state.iterdir()})
                    release.write(b"1")
                    release.flush()
                    stdout, stderr = managed.communicate(timeout=10)
                    return managed.returncode, stdout, stderr
                finally:
                    if managed.poll() is None:
                        managed.kill()

    def event(self, host, event):
        if host == "agy":
            return {"hookEventName": event, "conversationId": "12345678-abcd-1234-abcd-123456789abc", "fullyIdle": True,
                    "transcriptPath": str(self.transcript)}
        return {
            "hook_event_name": event, "session_id": "12345678-abcd-1234-abcd-123456789abc",
            "source": "resume" if event == "SessionStart" else "startup",
            "tool_name": "Write", "tool_input": {"file_path": str(self.context)},
            "turn_id" if host == "codex" else "prompt_id": "fixture-turn",
            "prompt": "synthetic prompt",
        }

    def test_launcher_entry_points_are_mapped(self):
        inventory = INVENTORY.read_text()
        for entry in (
            "Direct host startup", "agent-launch.py", "worker_loop.py",
            "phased-worker.sh", "role_standby.py", "attended-recovery.py",
        ):
            with self.subTest(entry=entry):
                self.assertIn(f"| {entry} |", inventory)

    def test_manifest_hooks_are_mapped(self):
        inventory = {
            row.split("`")[1] for row in INVENTORY.read_text().splitlines()
            if row.startswith("| `hook/")
        }
        manifest = {
            f"hook/{'native' if host == 'agy' else 'claude'}/{event}/{' '.join([script, *args])}"
            for host, event, script, args in hook_commands()
        }
        self.assertEqual(inventory, manifest)

    def test_denial_probes_detect_each_effect(self):
        for probe, error in (
            ("read", "project read"), ("metadata", "project metadata"),
            ("write", "prompt or trace write"), ("sqlite", "project database"),
            ("network", "network"), ("signer", "process or signer"),
        ):
            with self.subTest(probe=probe):
                result = self.invoke("probe", self.binary, probe)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"denied {error}", result.stderr)

    def test_every_hook_with_ordinary_and_managed_environment(self):
        for host, event_name, script, args in hook_commands():
            with self.subTest(host=host, event=event_name, script=script):
                event = self.event(host, event_name)
                if script == "intake-hook.py" and host != "agy":
                    event = {**event, "source": "startup"}
                for path in self.state.glob("binding.json.*"):
                    path.unlink()
                self.context.with_suffix(".started").unlink(missing_ok=True)
                self.calls.unlink(missing_ok=True)
                if args == ["stop"]:
                    self.context.with_suffix(".started").touch()
                status, stdout, stderr = self.invoke_pair(
                    script, args, event,
                    TIXOLOGY_TURN_BINDING=str(self.binding), TIXOLOGY_CLAIM_CONTEXT=str(self.context),
                    TIXOLOGY_INTAKE_HOST=host, TIXOLOGY_INTAKE_SNAPSHOT="d" * 64,
                    TIXOLOGY_INTAKE_WORKER="1" if host == "codex" else "",
                    TIXOLOGY_TURN_TRACE_PROJECT="fixture-project", TIXOLOGY_TURN_TRACE_HOST=host,
                    TIXOLOGY_TRACE_TICKET_ID="fixture-ticket", TIXOLOGY_PROFILE="fixture",
                )
                self.assertEqual((status, stderr), (0, ""))
                output = json.loads(stdout)
                calls = [json.loads(line) for line in self.calls.read_text().splitlines()] if self.calls.exists() else []
                if script == "intake-hook.py":
                    self.assertEqual(calls, [])
                    self.assertTrue(self.context.with_suffix(".started").is_file())
                    if host != "claude":
                        self.assertIn("fixture-project" if host == "codex" else "fixture-ticket", stdout)
                    else:
                        self.assertEqual(output, {})
                elif script == "trace-hook.py":
                    kinds = [call[4] for call in calls if call[:4] == ["--project", "fixture-project", "trace", "record"]]
                    self.assertEqual(kinds, {
                        "SessionStart": ["resume"], "SubagentStart": ["gap"],
                        "UserPromptSubmit": ["prompt", "gap"],
                    }[event_name])
                    self.assertEqual(output, {})
                elif args == ["comments"]:
                    self.assertEqual(calls, [["comments", "fixture-ticket", "--after", "0", "--project", "fixture-project"]])
                    self.assertIn("1 new informational comment", stdout)
                elif args == ["stop"]:
                    self.assertEqual(calls, [["turn-update", "--stdin"]])
                    self.assertEqual(output, {})
                else:
                    self.fail(f"Missing managed characterization for {script} {args}")

    def test_legacy_binding_alone_enters_project_state(self):
        # A2 must distinguish inherited legacy selectors from a verified assignment.
        result = self.invoke(
            "ordinary", "turn-update.py", "comments", event=self.event("codex", "PostToolUse"),
            TIXOLOGY_TURN_BINDING=str(self.binding),
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("denied project metadata", result.stderr)
        self.assertFalse(self.calls.exists())

    def test_explicit_launcher_enters_signer_preflight_without_assignment(self):
        # A plain host invocation does not use this explicit Tixology wrapper.
        result = self.invoke("ordinary", "agent-launch.py", "--", "codex")
        self.assertEqual(result.returncode, 1)
        self.assertIn("denied process or signer", result.stderr)
        self.assertFalse(self.calls.exists())


if __name__ == "__main__":
    if sys.argv[1:2] == ["--fixture"]:
        fixture_child(*sys.argv[2:])
    else:
        unittest.main()
