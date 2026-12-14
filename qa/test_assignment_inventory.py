"""Characterize the registered hook entry points with synthetic host events."""

from contextlib import chdir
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
sys.path.insert(0, str(PLUGIN / "scripts"))
import assignment
from process_identity import process_start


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
            if not managed or args[0] not in (str(root / "tix"), "/bin/ps"):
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
            "import json, os, sys, time\n"
            "from pathlib import Path\n"
            "args = sys.argv[1:]\n"
            "with Path(__file__).with_name('calls.jsonl').open('a') as log:\n"
            "    print(json.dumps(args), file=log)\n"
            "if args[-2:] == ['status', 'fixture-ticket'] and 'workflow' not in args:\n"
            "    generation = os.environ.get('TEST_SIGNED_GENERATION', 'a' * 64)\n"
            "    if os.environ.get('TEST_REPLACE_BINDING'):\n"
            "        path = Path(os.environ['TIXOLOGY_TURN_BINDING'])\n"
            "        binding = json.loads(path.read_text())\n"
            "        binding.update(generation='e' * 64, claim='f' * 64)\n"
            "        successor = path.with_name('successor.json')\n"
            "        successor.write_text(json.dumps(binding))\n"
            "        successor.chmod(0o600)\n"
            "        successor.replace(path)\n"
            "    status = os.environ.get('TEST_SIGNED_STATUS', 'claimed')\n"
    "    print(json.dumps(dict(id='fixture-ticket', status=status, claimant='b' * 64, generation=generation)))\n"
            "elif args[-3:] == ['request', 'GET', '/tasks/fixture-ticket/context/linked']:\n"
            "    print(json.dumps(dict(project='fixture-project', revision=int(os.environ.get('TEST_SIGNED_REVISION', '1')), pending_revision=None)))\n"
            "elif args[-3:] == ['workflow', 'status', 'fixture-ticket']:\n"
            "    role = os.environ.get('TEST_SIGNED_ROLE', 'urn:role:builder')\n"
            "    generation = int(os.environ.get('TEST_SIGNED_ROLE_GENERATION', '3'))\n"
            "    digest = os.environ.get('TEST_SIGNED_WORKFLOW', '5' * 64)\n"
            "    step = dict(role=role, lease_generation=generation, lease_event_id='4' * 64, route='work', lease_expires_at=time.time_ns() // 1000 + 60000000)\n"
            "    print(json.dumps(dict(work_revision=1, workflow=dict(digest=digest), steps=[step])))\n"
            "elif args[:1] == ['comments']:\n"
            "    print(json.dumps(dict(cursor=1, updates=[dict(kind='comment')])))\n"
            "elif args[:1] == ['turn-update']:\n"
            "    assert json.load(sys.stdin)['ticket'] == 'fixture-ticket'\n"
            "    if os.environ.get('TEST_PENDING'):\n"
            "        sys.exit(3)\n"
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

    def selectors(self, host):
        return dict(
            TIXOLOGY_TURN_BINDING=str(self.binding), TIXOLOGY_CLAIM_CONTEXT=str(self.context),
            TIXOLOGY_INTAKE_HOST=host, TIXOLOGY_INTAKE_SNAPSHOT="d" * 64,
            TIXOLOGY_INTAKE_WORKER="1" if host == "codex" else "",
            TIXOLOGY_TURN_TRACE_PROJECT="fixture-project", TIXOLOGY_TURN_TRACE_HOST=host,
            TIXOLOGY_TRACE_TICKET_ID="fixture-ticket", TIXOLOGY_PROFILE="fixture",
        )

    def activate(self, host, *, opening=False):
        env = {**self.env, **self.selectors(host)}
        with chdir(self.state):
            path, receipt = assignment.prepare(env, json.loads(self.binding.read_text()))
        assignment.publish(path, receipt, os.getpid(), process_start(os.getpid()))
        if not opening:
            session = self.event(host, "Stop").get("session_id" if host != "agy" else "conversationId")
            assignment.pin_session(assignment.session_pin(path), session)
        return {**env, assignment.ACTIVATION: str(path)}

    def effect_calls(self):
        calls = self.calls.read_text().splitlines() if self.calls.exists() else []
        return [args for line in calls if (args := json.loads(line))[:1] != ["--origin"]]

    def test_predecessor_cannot_make_effect_after_binding_replacement(self):
        args = ["stop", assignment.FLAG]
        event = self.event("codex", "Stop")
        self.context.with_suffix(".started").touch()
        predecessor = self.activate("codex")
        rejected = self.invoke("managed", "turn-update.py", *args, event=event, **predecessor,
                               TEST_REPLACE_BINDING="1")
        self.assertEqual(rejected.returncode, 1, rejected.stderr)
        self.assertIn("generation is no longer current", rejected.stderr)
        self.assertEqual(self.effect_calls(), [])
        self.assertFalse(self.binding.with_suffix(".json.sqlite3").exists())
        successor = self.activate("codex")
        accepted = self.invoke("managed", "turn-update.py", *args, event=event, **successor,
                               TEST_SIGNED_GENERATION="e" * 64)
        self.assertEqual((accepted.returncode, accepted.stderr), (0, ""))
        self.assertEqual(self.effect_calls(), [["turn-update", "--stdin"]])

    def test_explicit_replay_cannot_use_a_replaced_outbox_generation(self):
        self.context.with_suffix(".started").touch()
        env = self.activate("codex")
        pending = self.invoke("managed", "turn-update.py", "stop", assignment.FLAG,
                              event=self.event("codex", "Stop"), **env, TEST_PENDING="1")
        self.assertEqual(pending.returncode, 1, pending.stderr)
        self.assertIn("remains pending", pending.stderr)
        binding = json.loads(self.binding.read_text())
        self.binding.write_text(json.dumps({**binding, "generation": "e" * 64}))
        replay = self.invoke("managed", "turn-update.py", "retry", **self.selectors("codex"))
        self.assertEqual(replay.returncode, 1, replay.stderr)
        self.assertIn("outbox generation", replay.stderr)
        self.assertEqual(self.effect_calls(), [["turn-update", "--stdin"]])
        self.binding.write_text(json.dumps(binding))
        replay = self.invoke("managed", "turn-update.py", "retry", **self.selectors("codex"))
        self.assertEqual(replay.returncode, 0, replay.stderr)
        self.assertEqual(self.effect_calls(), [
            ["turn-update", "--stdin"], ["turn-update", "--stdin"],
            ["--project", "fixture-project", "trace", "record", "retry", "--host", "codex", "--coverage", "partial"],
        ])

    def test_mismatched_role_revision_workspace_or_session_stops_effects(self):
        context = json.loads(self.context.read_text())
        context["assignment"] = {"role": "urn:role:builder", "lease_generation": 3,
                                 "lease_event_id": "4" * 64, "workflow_digest": "5" * 64}
        self.context.write_text(json.dumps(context))
        env = self.activate("codex")
        for changes, selectors, diagnostic in (
            ({}, {"TEST_SIGNED_ROLE": "urn:role:reviewer"}, "workflow role"),
            ({}, {"TEST_SIGNED_ROLE_GENERATION": "4"}, "workflow role"),
            ({}, {"TEST_SIGNED_WORKFLOW": "6" * 64}, "workflow role"),
            ({}, {"TEST_SIGNED_REVISION": "2"}, "work revision"),
            ({"cwd": str(self.state / "unassigned")}, {}, "workspace"),
            ({}, {"TIXOLOGY_TURN_WORKSPACE": str(self.state / "unassigned")}, "workspace"),
            ({}, {"TIXOLOGY_PROFILE": "other"}, "selectors"),
            ({}, {"TIXOLOGY_TURN_BINARY": str(self.state / "unknown")}, "selectors"),
            ({"session_id": "22345678-abcd-1234-abcd-123456789abc"}, {}, "session"),
        ):
            with self.subTest(changes=changes, selectors=selectors):
                event = {**self.event("codex", "PostToolUse"), **changes}
                rejected = self.invoke("managed", "turn-update.py", "comments", assignment.FLAG,
                                       event=event, **{**env, **selectors})
                self.assertEqual(rejected.returncode, 1, rejected.stderr)
                self.assertIn(diagnostic, rejected.stderr)
                self.assertEqual(self.effect_calls(), [])

    def test_terminal_transition_preserves_predecessor_stop_receipt(self):
        self.context.with_suffix(".started").touch()
        env = self.activate("codex")
        event = self.event("codex", "Stop")
        args = ["stop", assignment.FLAG]
        accepted = self.invoke("managed", "turn-update.py", *args, event=event, **env)
        self.assertEqual((accepted.returncode, accepted.stderr), (0, ""))
        terminal = self.invoke("managed", "turn-update.py", *args, event=event, **env,
                               TEST_SIGNED_STATUS="completed")
        self.assertEqual(terminal.returncode, 1, terminal.stderr)
        self.assertIn("generation is no longer current", terminal.stderr)
        status = self.invoke("managed", "turn-update.py", "status", **self.selectors("codex"))
        self.assertEqual((status.returncode, status.stderr), (0, ""))
        self.assertEqual([row["delivery"] for row in json.loads(status.stdout)], ["accepted"])
        self.assertEqual(self.effect_calls(), [["turn-update", "--stdin"]])

    def test_new_session_cannot_replace_existing_session_pin(self):
        env = self.activate("codex", opening=True)
        hook = "intake-hook.py"
        event = {**self.event("codex", "SessionStart"), "source": "startup"}
        accepted = self.invoke("managed", hook, assignment.FLAG, event=event, **env)
        self.assertEqual((accepted.returncode, accepted.stderr), (0, ""))
        event["session_id"] = "22345678-abcd-1234-abcd-123456789abc"
        rejected = self.invoke("managed", hook, assignment.FLAG, event=event, **env)
        self.assertEqual(rejected.returncode, 1, rejected.stderr)
        self.assertIn("session differs", rejected.stderr)
        reply = json.loads(self.binding.with_suffix(".json.session.json").read_text())
        self.assertNotEqual(reply["session"], event["session_id"])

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
                if args[:1] == ["stop"]:
                    self.context.with_suffix(".started").touch()
                status, stdout, stderr = self.invoke_pair(
                    script, args, event, **self.activate(host, opening=script == "intake-hook.py"),
                )
                self.assertEqual((status, stderr), (0, ""))
                output = json.loads(stdout)
                calls = self.effect_calls()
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
                elif args[:1] == ["comments"]:
                    self.assertEqual(calls, [["comments", "fixture-ticket", "--after", "0", "--project", "fixture-project"]])
                    self.assertIn("1 new informational comment", stdout)
                elif args[:1] == ["stop"]:
                    self.assertEqual(calls, [["turn-update", "--stdin"]])
                    self.assertEqual(output, {})
                else:
                    self.fail(f"Missing managed characterization for {script} {args}")

    def test_inherited_selectors_do_not_activate_registered_hooks(self):
        for host, event_name, script, args in hook_commands():
            with self.subTest(host=host, event=event_name, script=script):
                event = self.event(host, event_name)
                if script == "intake-hook.py" and host != "agy":
                    event = {**event, "source": "startup"}
                result = self.invoke(
                    "ordinary", script, *args, event=event,
                    TIXOLOGY_TURN_BINDING=str(self.binding), TIXOLOGY_CLAIM_CONTEXT=str(self.context),
                    TIXOLOGY_INTAKE_HOST=host, TIXOLOGY_INTAKE_SNAPSHOT="d" * 64,
                    TIXOLOGY_TURN_TRACE_PROJECT="fixture-project", TIXOLOGY_TURN_TRACE_HOST=host,
                    TIXOLOGY_TRACE_TICKET_ID="fixture-ticket", TIXOLOGY_PROFILE="fixture",
                )
                self.assertEqual((result.returncode, result.stderr), (0, ""))
                self.assertEqual(json.loads(result.stdout), {})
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
