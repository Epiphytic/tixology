"""Characterize the registered hook entry points with synthetic host events."""

from contextlib import chdir, closing, contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import select
import shlex
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]
INVENTORY = ROOT / "crates/workflow/operating-inventory.md"
PLUGIN = Path(os.environ.get("TIX_ASSIGNMENT_TEST_PLUGIN", ROOT / "integrations/agent-turn"))
sys.path.insert(0, str(PLUGIN / "scripts"))
import assignment
import trace_context
from execution_brief import canonical
from intake import record_session
from path_policy import Ledger
from path_policy_hook import receipt_path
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
    memory_git = os.environ.pop("TEST_ASSIGNMENT_MEMORY_GIT", "")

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
            if (managed and memory_git and event == "subprocess.Popen" and args[0] == "git"
                    and list(map(str, args[1][1:])) == ["-C", str(root), "rev-parse", "--path-format=absolute", "--git-common-dir"]
                   ):
                return
            if not managed or args[0] not in (str(root / "tix"), "/bin/ps", "/usr/bin/ps"):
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
    installed = Path(os.environ.pop("TEST_ASSIGNMENT_PLUGIN", str(PLUGIN)))
    path = Path(target) if mode == "probe" else installed / "scripts" / target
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
        if "TIX_ASSIGNMENT_TEST_PLUGIN" in os.environ:
            self.env["TIX_ASSIGNMENT_TEST_PLUGIN"] = str(PLUGIN)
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
            "    if os.environ.get('TEST_REMOTE_SUCCESSOR') and Path('remote-successor').exists():\n"
            "        generation = 'e' * 64\n"
            "    if os.environ.get('TEST_RACE_STOP'):\n"
            "        root = Path(__file__).parent\n"
            "        (root / 'race-ready').touch()\n"
            "        while not (root / 'race-release').exists(): time.sleep(.01)\n"
            "    status = os.environ.get('TEST_SIGNED_STATUS', 'claimed')\n"
    "    print(json.dumps(dict(id='fixture-ticket', status=status, claimant='b' * 64, generation=generation)))\n"
            "elif args[-3:] == ['request', 'GET', '/tasks/fixture-ticket/context/linked']:\n"
            "    if os.environ.get('TEST_OFFLINE'):\n"
            "        sys.exit(3)\n"
            "    if os.environ.get('TEST_SLOW_CONTEXT'):\n"
            "        time.sleep(5)\n"
            "    if os.environ.get('TEST_REMOTE_SUCCESSOR'):\n"
            "        Path('remote-successor').touch()\n"
            "    print(json.dumps(dict(project='fixture-project', revision=int(os.environ.get('TEST_SIGNED_REVISION', '1')), pending_revision=None)))\n"
            "elif args[-3:] == ['workflow', 'status', 'fixture-ticket']:\n"
            "    role = os.environ.get('TEST_SIGNED_ROLE', 'urn:role:builder')\n"
            "    generation = int(os.environ.get('TEST_SIGNED_ROLE_GENERATION', '3'))\n"
            "    digest = os.environ.get('TEST_SIGNED_WORKFLOW', '5' * 64)\n"
            "    step = dict(role=role, lease_generation=generation, lease_event_id='4' * 64, route='work', lease_expires_at=time.time_ns() // 1000 + 60000000)\n"
            "    print(json.dumps(dict(work_revision=1, workflow=dict(digest=digest), steps=[step])))\n"
            "elif args[-5:] == ['request', 'POST', '/tasks/fixture-ticket/policy/check', '--json', '-']:\n"
            "    assert args[:4] == ['--origin', 'https://fixture.invalid', '--project', 'fixture-project'], args\n"
            "    request = json.load(sys.stdin)\n"
            "    with Path(__file__).with_name('path-policy-requests.jsonl').open('a') as log:\n"
            "        print(json.dumps(request), file=log)\n"
            "    if os.environ.get('TEST_POLICY_REVOKED'):\n"
            "        sys.exit(3)\n"
            "    requirement = dict(kind='test', effect='require', test='check fixture output')\n"
            "    rule = dict(id='fixture-policy', revision=2, requirements=[requirement])\n"
            "    print(json.dumps(dict(format='path-policy-v1', project='fixture-project', ticket='fixture-ticket',\n"
            "        revision=1, paths=request['paths'] + (['context.json'] if os.environ.get('TEST_MEMORY_CANDIDATE') and request.get('include_declared_revision_paths') else []), ready=True, unresolved_paths=False,\n"
            "        rules=[rule], requirements=[requirement])))\n"
            "elif args[4:6] == ['learn', 'eligible']:\n"
            "    request = json.load(sys.stdin)\n"
            "    if os.environ.get('TEST_MEMORY_FAIL_DISCOVERY'): sys.exit(3)\n"
            "    candidate = json.loads(os.environ.get('TEST_MEMORY_CANDIDATE', '{}'))\n"
            "    relevant = os.environ.get('TEST_MEMORY_FILE') in request['scope'].get('files', [])\n"
            "    selected = [candidate] if candidate and relevant else []\n"
            "    if relevant and os.environ.get('TEST_MEMORY_SPARSE_PAGES') and 'ids' not in request:\n"
            "        position = int(request.get('after', 'sparse-0').split('-')[-1])\n"
            "        cursor = f'sparse-{position + 1}' if position < 2 + int(os.environ.get('TEST_MEMORY_EXTRA_PAGES', '0')) else None\n"
            "    else:\n"
            "        cursor = None\n"
            "    if cursor: selected = []\n"
            "    print(json.dumps(dict(format='memory-delivery-eligibility-v1', session='1' * 64,\n"
            "        candidates=selected, next_cursor=cursor)))\n"
            "elif args[4:6] == ['learn', 'read']:\n"
            "    candidate = json.loads(os.environ['TEST_MEMORY_CANDIDATE'])\n"
            "    print(json.dumps(dict(candidate, format='memory-v1', body='Run fixture check before editing.',\n"
            "        published_at=90, evidence=['fixture check output'])))\n"
            "elif args[-4:] == ['comments', 'fixture-ticket', '--after', '0']:\n"
            "    payload = os.environ.get('TEST_SIGNED_TERMINAL_RECEIPT')\n"
            "    rows = [json.loads(payload)] if payload else []\n"
            "    print(json.dumps(dict(cursor=1 if rows else 0, updates=rows, next_cursor=None)))\n"
            "elif args[:1] == ['comments']:\n"
            "    print(json.dumps(dict(cursor=1, updates=[dict(kind='comment')])))\n"
            "elif args[:1] == ['turn-update']:\n"
            "    assert json.load(sys.stdin)['ticket'] == 'fixture-ticket'\n"
            "    if os.environ.get('TEST_PENDING'):\n"
            "        sys.exit(3)\n"
            "else:\n"
            "    assert args[:3] == ['--project', 'fixture-project', 'trace'], args\n"
            "    with Path(__file__).with_name('correlations.jsonl').open('a') as log:\n"
            "        print(json.dumps([args[4], os.environ.get('TIXOLOGY_TRACE_RUN_ID')]), file=log)\n"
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
            session = "12345678-abcd-1234-abcd-123456789abc"
            data = {"hookEventName": event, "conversationId": session, "rootConversationId": session,
                    "fullyIdle": True, "executionNum": 0, "continuationActive": False,
                    "terminationReason": "NO_TOOL_CALL", "transcriptPath": str(self.transcript)}
            if event == "PreToolUse":
                data["toolCall"] = {"id": "tc-1", "name": "write_file", "args": {"Path": str(self.context)}}
            return data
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
            "Direct host startup", "agent-launch.py", "worker_loop.py", "pool_rollout.py",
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

    def activate(self, host, *, opening=False, **extra):
        env = {**self.env, **self.selectors(host), **extra}
        with chdir(self.state):
            path, receipt = assignment.prepare(env, json.loads(self.binding.read_text()))
        assignment.publish(path, receipt, os.getpid(), process_start(os.getpid()))
        if not opening:
            session = self.event(host, "Stop").get("session_id" if host != "agy" else "conversationId")
            assignment.pin_session(assignment.session_pin(path), session)
        return {**env, assignment.ACTIVATION: str(path)}

    @contextmanager
    def activate_path_policy(self, host, session, **extra):
        original = self.context.read_bytes()
        snapshot = json.loads(original)
        payload = {
            "format": "execution-brief-v1", "project": "fixture-project", "generation": "a" * 64,
            "revision": 1, "input_revisions": {"pinned": 1},
            "task": {"id": "fixture-ticket", "document": {}}, "progress": {},
            "policy": {"ready": True, "requirements": [], "conflicts": [], "missing_permissions": [],
                       "path_check": "path-policy-v1"},
            "rules": [], "references": [], "dependencies": [], "pending_changes": [],
            "workflow": None, "state": None, "review": None, "blockers": [], "verification": [],
        }
        snapshot["execution_brief"] = {"payload": payload, "sha256": sha256(canonical(payload)).hexdigest()}
        self.context.write_text(json.dumps(snapshot))
        receipt = receipt_path(self.binding)
        try:
            with Ledger(receipt, session) as ledger:
                ledger.track(["context.json"])
            yield self.activate(host, **extra)
        finally:
            self.context.write_bytes(original)
            receipt.unlink()
            receipt.with_suffix(".lock").unlink()

    def check_path_policy_pair(self, host, event_name, script, args):
        event = self.event(host, event_name)
        reset = event_name == "SessionStart"
        if reset:
            event["source"] = "compact"
        self.calls.unlink(missing_ok=True)
        log = self.state / "path-policy-requests.jsonl"
        log.unlink(missing_ok=True)
        session = event["conversationId" if host == "agy" else "session_id"]
        with self.activate_path_policy(host, session) as env:
            status, stdout, stderr = self.invoke_pair(script, args, event, **env)
        self.assertEqual((status, stderr), (0, ""))
        expected = dict(generation="a" * 64, revision=1, paths=["context.json"], access="edit", unknown=False)
        if reset:
            expected["include_declared_revision_paths"] = True
        self.assertEqual([json.loads(line) for line in log.read_text().splitlines()], [expected])
        self.assertEqual(self.effect_calls(), [])
        if host == "agy":
            reply = json.loads(stdout)
            self.assertEqual(reply["decision"], "deny")
            self.assertIn("check fixture output", reply["reason"])
            return
        reply = json.loads(stdout)["hookSpecificOutput"]
        self.assertEqual(reply["hookEventName"], event_name)
        if reset:
            self.assertIn("check fixture output", reply["additionalContext"])
        else:
            self.assertEqual(reply["permissionDecision"], "deny")
            self.assertIn("check fixture output", reply["permissionDecisionReason"])

    def effect_calls(self):
        calls = self.calls.read_text().splitlines() if self.calls.exists() else []
        return [args for line in calls if (args := json.loads(line))[:1] != ["--origin"]]

    def test_predecessor_cannot_deliver_while_its_successor_runs(self):
        args = ["stop", assignment.FLAG]
        event = self.event("codex", "Stop")
        self.context.with_suffix(".started").touch()
        original = self.binding
        binding = json.loads(original.read_text())
        predecessor = self.activate("codex")
        with subprocess.Popen(
            self.command("managed", "turn-update.py", args), cwd=self.state,
            env={**predecessor, "TEST_RACE_STOP": "1"}, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        ) as old:
            try:
                with old.stdin as stream:
                    json.dump(event, stream)
                old.stdin = None
                deadline = time.monotonic() + 2
                while not (self.state / "race-ready").exists() and old.poll() is None and time.monotonic() < deadline:
                    time.sleep(.01)
                self.assertTrue((self.state / "race-ready").exists(), "predecessor did not reach signed verification")

                replacement = {**binding, "generation": "e" * 64, "claim": "f" * 64}
                retired = self.state / "new-binding"
                retired.write_text(json.dumps(replacement))
                retired.chmod(0o600)
                retired.replace(original)
                successor = self.state / "successor"
                successor.mkdir(mode=0o700)
                self.binding = successor / "binding.json"
                self.binding.write_text(json.dumps(replacement))
                self.binding.chmod(0o600)
                accepted = self.invoke("managed", "turn-update.py", *args, event=event, **self.activate("codex"),
                                       TEST_SIGNED_GENERATION="e" * 64)
                self.assertEqual((accepted.returncode, accepted.stderr), (0, ""))
                self.assertIsNone(old.poll(), "predecessor must still be in flight")
                (self.state / "race-release").touch()
                _, diagnostic = old.communicate(timeout=10)
                self.assertEqual(old.returncode, 1)
                self.assertIn("generation is no longer current", diagnostic)
            finally:
                if old.poll() is None:
                    old.kill()
        with closing(sqlite3.connect(original.with_suffix(".json.sqlite3"))) as journal:
            self.assertEqual(journal.execute("SELECT delivery FROM updates").fetchall(), [("rejected",)])
        self.assertEqual(self.effect_calls(), [["turn-update", "--stdin"]])

    def test_offline_stop_enqueues_then_retry_requires_signed_generation(self):
        env = self.activate("codex")
        self.context.with_suffix(".started").touch()
        stop = self.invoke("managed", "turn-update.py", "stop", assignment.FLAG,
                           event=self.event("codex", "Stop"), **env, TEST_OFFLINE="1")
        self.assertEqual(stop.returncode, 1, stop.stderr)
        self.assertIn("remains pending", stop.stderr)
        with closing(sqlite3.connect(self.binding.with_suffix(".json.sqlite3"))) as journal:
            self.assertEqual(journal.execute("SELECT delivery FROM updates").fetchall(), [("pending",)])
        self.assertEqual(self.effect_calls(), [])
        # A signed mismatch rejects this update without sending it.
        replay = self.invoke("managed", "turn-update.py", "retry", **self.selectors("codex"),
                             TEST_SIGNED_GENERATION="e" * 64)
        self.assertEqual(replay.returncode, 1, replay.stderr)
        self.assertIn("generation is no longer current", replay.stderr)
        with closing(sqlite3.connect(self.binding.with_suffix(".json.sqlite3"))) as journal:
            self.assertEqual(journal.execute("SELECT delivery FROM updates").fetchall(), [("rejected",)])
        self.assertEqual(self.effect_calls(), [])

    def test_retry_recovers_offline_stop_once_after_host_files_are_gone(self):
        env = self.activate("codex")
        activation_path = Path(env[assignment.ACTIVATION])
        expected = assignment.private_json(activation_path)["attempt"]
        self.context.with_suffix(".started").touch()
        pending = self.invoke("managed", "turn-update.py", "stop", assignment.FLAG,
                              event=self.event("codex", "Stop"), **env, TEST_OFFLINE="1")
        self.assertIn("remains pending", pending.stderr)
        activation_path.unlink()
        assignment.session_pin(activation_path).unlink()
        self.context.unlink()
        for _ in range(2):
            retry = self.invoke("managed", "turn-update.py", "retry", **self.selectors("codex"))
            self.assertEqual((retry.returncode, retry.stderr), (0, ""))
        with closing(sqlite3.connect(self.binding.with_suffix(".json.sqlite3"))) as journal:
            self.assertEqual(journal.execute("SELECT delivery FROM updates").fetchall(), [("accepted",)])
            [proof] = journal.execute("SELECT proof FROM update_authority").fetchone()
            self.assertEqual(json.loads(proof)["attempt"], expected)
        self.assertEqual([row for row in self.effect_calls() if row[0] == "turn-update"], [["turn-update", "--stdin"]])
        self.assertEqual([json.loads(row) for row in (self.state / "correlations.jsonl").read_text().splitlines()],
                         [["retry", expected]])

    def test_lost_stop_reply_can_be_reconciled_without_replaying_retired_generation(self):
        self.context.with_suffix(".started").touch()
        env = self.activate("codex")
        pending = self.invoke("managed", "turn-update.py", "stop", assignment.FLAG,
                              event=self.event("codex", "Stop"), **env, TEST_PENDING="1",
                              TIXOLOGY_TURN_STATE="completed")
        self.assertIn("remains pending", pending.stderr)
        with closing(sqlite3.connect(self.binding.with_suffix(".json.sqlite3"))) as journal:
            [raw] = journal.execute("SELECT payload FROM updates").fetchone()
        payload = json.loads(raw)
        receipt = dict(kind="turn_update", task_id=payload["ticket"], claim_id=payload["claim"],
                       turn_id=payload["turn_id"], owner="b" * 64,
                       state=payload["state"], comment=payload["comment"])
        replay = self.invoke("managed", "turn-update.py", "retry", **self.selectors("codex"),
                             TEST_SIGNED_STATUS="completed", TEST_SIGNED_TERMINAL_RECEIPT=json.dumps(receipt))
        self.assertEqual((replay.returncode, replay.stderr), (0, ""))
        with closing(sqlite3.connect(self.binding.with_suffix(".json.sqlite3"))) as journal:
            self.assertEqual(journal.execute("SELECT delivery FROM updates").fetchall(), [("accepted",)])
        self.assertEqual([row for row in self.effect_calls() if row[0] == "turn-update"], [["turn-update", "--stdin"]])

    def test_comments_fence_a_remote_successor_during_signed_context_read(self):
        result = self.invoke("managed", "turn-update.py", "comments", assignment.FLAG,
                             event=self.event("codex", "PostToolUse"), **self.activate("codex"),
                             TEST_REMOTE_SUCCESSOR="1")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("generation is no longer current", result.stderr)
        self.assertEqual(self.effect_calls(), [])
        self.assertFalse(self.binding.with_suffix(".json.sqlite3").exists())

    def test_comments_signed_timeout_is_quiet_and_keeps_project_state_untouched(self):
        result = self.invoke("managed", "turn-update.py", "comments", assignment.FLAG,
                             event=self.event("codex", "PostToolUse"), **self.activate("codex"),
                             TIXOLOGY_RECOVERY_BUDGET_MS="150", TEST_SLOW_CONTEXT="1")
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        self.assertEqual(json.loads(result.stdout), {})
        self.assertEqual(self.effect_calls(), [])
        self.assertFalse(self.binding.with_suffix(".json.sqlite3").exists())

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
        self.assertEqual((terminal.returncode, terminal.stderr), (0, ""))
        status = self.invoke("managed", "turn-update.py", "status", **self.selectors("codex"))
        self.assertEqual((status.returncode, status.stderr), (0, ""))
        self.assertEqual([row["delivery"] for row in json.loads(status.stdout)], ["accepted"])
        self.assertEqual(self.effect_calls(), [["turn-update", "--stdin"]])

    def test_configure_does_not_publish_an_unvalidated_attempt_for_antigravity(self):
        with (patch.dict(os.environ, self.env, clear=True),
              patch.object(trace_context, "invoke", return_value=Mock(returncode=0, stdout='{"enabled":true}')),
              patch.object(trace_context, "record") as record):
            env = trace_context.configure(["agy"], json.loads(self.binding.read_text()), attempt="1" * 32)
        record.assert_not_called()
        self.assertNotIn("TIXOLOGY_TRACE_RUN_ID", env)

    def test_new_session_cannot_replace_existing_session_pin(self):
        env = self.activate("codex", opening=True)
        hook = "intake-hook.py"
        event = {**self.event("codex", "SessionStart"), "source": "startup"}
        accepted = self.invoke("managed", hook, assignment.FLAG, event=event, **env)
        self.assertEqual(accepted.returncode, 0, accepted.stderr)
        attempt = assignment.private_json(Path(env[assignment.ACTIVATION]))["attempt"]
        self.assertEqual(json.loads(accepted.stderr), {"event": "assignment_authorized", "attempt": attempt})
        duplicate = self.invoke("managed", "trace-hook.py", assignment.FLAG, event=event, **env)
        self.assertEqual((duplicate.returncode, duplicate.stderr), (0, ""))
        self.assertEqual([json.loads(row) for row in (self.state / "correlations.jsonl").read_text().splitlines()],
                         [["launch", attempt]])
        event["session_id"] = "22345678-abcd-1234-abcd-123456789abc"
        rejected = self.invoke("managed", hook, assignment.FLAG, event=event, **env)
        self.assertEqual(rejected.returncode, 1, rejected.stderr)
        self.assertIn("session differs", rejected.stderr)
        reply = json.loads(self.binding.with_suffix(".json.session.json").read_text())
        self.assertNotEqual(reply["session"], event["session_id"])

    def test_clear_cannot_reopen_an_assigned_session(self):
        env = self.activate("codex")
        event = {**self.event("codex", "SessionStart"), "source": "clear"}
        result = self.invoke("managed", "intake-hook.py", assignment.FLAG, event=event, **env)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("Start a new assigned launch", result.stderr)
        self.assertFalse(self.context.with_suffix(".started").exists())

    def test_path_policy_requires_current_signed_authority(self):
        event = self.event("codex", "PreToolUse")
        with self.activate_path_policy("codex", event["session_id"]) as env:
            result = self.invoke("managed", "path_policy_hook.py", event=event, **env, TEST_POLICY_REVOKED="1")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertIn("could not verify", result.stderr)
        [request] = (self.state / "path-policy-requests.jsonl").read_text().splitlines()
        self.assertEqual(json.loads(request)["generation"], "a" * 64)
        self.assertEqual(self.effect_calls(), [])

    def test_installed_codex_memory_hook(self):
        self.check_installed_memory("codex")

    def test_installed_claude_memory_hook(self):
        self.check_installed_memory("claude")

    def check_installed_memory(self, host):
        installed = self.state / "installed-agent-turn"
        shutil.copytree(PLUGIN, installed)
        options = dict(TIXOLOGY_MEMORY_SESSION="d" * 64, TEST_ASSIGNMENT_PLUGIN=str(installed),
                       TEST_MEMORY_FILE="context.json", TEST_ASSIGNMENT_MEMORY_GIT="1",
                       TEST_MEMORY_SPARSE_PAGES="1", TIXOLOGY_MEMORY_DELIVERY_POLICY='{"threshold":52}')
        candidate = dict(id="fixture-memory", reason="critical", criticality="critical",
                         meaningful_revision=1, meaningful_at=100, origin_session="2" * 64,
                         revision_session="3" * 64)
        event = self.event(host, "SessionStart")
        event["source"] = "startup"
        with self.activate_path_policy(host, event["session_id"], **options) as env:
            def invoke(name, *, environment=env, **tool):
                result = self.invoke("managed", "memory_hook.py", event={**event, "hook_event_name": name, **tool},
                                     **environment, TEST_MEMORY_CANDIDATE=json.dumps(candidate))
                self.assertEqual((result.returncode, result.stderr), (0, ""))
                return json.loads(result.stdout)

            opened = invoke("SessionStart")
            self.assertIn("Run fixture check", opened["hookSpecificOutput"]["additionalContext"])
            self.assertEqual(invoke("UserPromptSubmit"), {})
            read = {"tool_name": "Read", "tool_input": {"file_path": str(self.context)}}
            self.assertEqual(invoke("PreToolUse", **read), {})
            candidate.update(meaningful_revision=2, reason="explicit_new", criticality="high")
            latest = invoke("PreToolUse", **read)
            self.assertIn("fixture check output", latest["hookSpecificOutput"]["additionalContext"])
            edit = dict(read, tool_name="Edit")
            candidate.update(meaningful_revision=3, reason="score_threshold")
            self.assertIn("fixture check output", invoke("PreToolUse", **edit)["hookSpecificOutput"]["additionalContext"])
            record_session(self.binding, host, json.loads(self.binding.read_text()), event["session_id"],
                           env["TIXOLOGY_INTAKE_SNAPSHOT"])
            resumed = self.activate(host, opening=True, TIXOLOGY_INTAKE_RESUME=event["session_id"], **options)
            self.assertEqual(invoke("SessionStart", environment=resumed, source="resume"), {})
            candidate.update(meaningful_revision=4, origin_session="1" * 64)
            self.assertEqual(invoke("PreToolUse", **read), {})
            candidate.update(meaningful_revision=5, origin_session="2" * 64, revision_session="1" * 64)
            self.assertEqual(invoke("PreToolUse", **edit), {})
            candidate.update(meaningful_revision=6, revision_session="3" * 64)
            revoked = dict(env, TEST_POLICY_REVOKED="1")
            self.assertEqual(invoke("PreToolUse", environment=revoked, **read), {})
            stale = dict(env, TEST_SIGNED_GENERATION="e" * 64)
            self.assertEqual(invoke("UserPromptSubmit", environment=stale), {})

    def test_memory_startup_caps_pages_and_backs_off_failed_scope(self):
        installed = self.state / "installed-agent-turn"
        shutil.copytree(PLUGIN, installed)
        options = dict(TIXOLOGY_MEMORY_SESSION="d" * 64, TEST_ASSIGNMENT_PLUGIN=str(installed),
                       TEST_MEMORY_FILE="context.json", TEST_ASSIGNMENT_MEMORY_GIT="1",
                       TEST_MEMORY_SPARSE_PAGES="1", TEST_MEMORY_EXTRA_PAGES="1")
        candidate = dict(id="fixture-memory", reason="critical", criticality="critical",
                         meaningful_revision=1, meaningful_at=100, origin_session="2" * 64,
                         revision_session="3" * 64)
        event = dict(self.event("codex", "SessionStart"), source="startup")

        def discoveries():
            return sum(json.loads(line)[4:6] == ["learn", "eligible"]
                       for line in self.calls.read_text().splitlines())

        with self.activate_path_policy("codex", event["session_id"], **options) as env:
            def output(**override):
                result = self.invoke("managed", "memory_hook.py", event=event, **(env | override),
                                     TEST_MEMORY_CANDIDATE=json.dumps(candidate))
                self.assertEqual((result.returncode, result.stderr), (0, ""))
                return json.loads(result.stdout)

            self.assertEqual(output(TIXOLOGY_MEMORY_DELIVERY_POLICY='{"threshold":0}'), {})
            self.assertFalse(self.calls.exists())
            self.assertEqual(output(), {})
            self.assertEqual(discoveries(), 3)
            self.assertIn("Run fixture check", output()["hookSpecificOutput"]["additionalContext"])
            self.assertEqual(discoveries(), 5)
            policy = '{"threshold":51}'
            self.assertEqual(output(TIXOLOGY_MEMORY_DELIVERY_POLICY=policy, TEST_MEMORY_FAIL_DISCOVERY="1"), {})
            self.assertEqual(discoveries(), 6)
            self.assertEqual(output(TIXOLOGY_MEMORY_DELIVERY_POLICY=policy), {})
            self.assertEqual(discoveries(), 6)

    def test_every_hook_with_ordinary_and_managed_environment(self):
        for host, event_name, script, args in hook_commands():
            with self.subTest(host=host, event=event_name, script=script):
                if script == "memory_hook.py":
                    event = self.event(host, event_name)
                    for mode, env in (("ordinary", {}), ("managed", self.activate(host))):
                        result = self.invoke(mode, script, *args, event=event, **env)
                        self.assertEqual((result.returncode, result.stderr), (0, ""))
                        self.assertEqual(json.loads(result.stdout), {})
                    continue
                if script == "path_policy_hook.py":
                    self.check_path_policy_pair(host, event_name, script, args)
                    continue
                event = self.event(host, event_name)
                if event_name == "SessionStart" and host != "agy":
                    event = {**event, "source": "startup"}
                if script == "commit-notification-hook.py":
                    self.calls.unlink(missing_ok=True)
                    managed = self.activate(host, opening=event_name == "SessionStart")
                    for mode, env in (("ordinary", {"TIXOLOGY_MEMORY_SESSION": "1" * 64}),
                                      ("managed", managed)):
                        result = self.invoke(mode, script, *args, event=event, **env)
                        self.assertEqual((result.returncode, result.stderr), (0, ""))
                        self.assertEqual(json.loads(result.stdout), {})
                        self.assertEqual(self.effect_calls(), [])
                    continue
                for path in self.state.glob("binding.json.*"):
                    path.unlink()
                self.context.with_suffix(".started").unlink(missing_ok=True)
                self.calls.unlink(missing_ok=True)
                if args[:1] == ["stop"]:
                    self.context.with_suffix(".started").touch()
                status, stdout, stderr = self.invoke_pair(
                    script, args, event, **self.activate(host, opening=event_name == "SessionStart"),
                )
                self.assertEqual(status, 0, stderr)
                if event_name == "SessionStart":
                    self.assertEqual(json.loads(stderr)["event"], "assignment_authorized")
                else:
                    self.assertEqual(stderr, "")
                output = json.loads(stdout)
                calls = self.effect_calls()
                if script == "intake-hook.py":
                    kinds = [call[4] for call in calls]
                    self.assertEqual(kinds, [] if host == "agy" else ["launch"])
                    self.assertTrue(self.context.with_suffix(".started").is_file())
                    if host != "claude":
                        self.assertIn("fixture-project" if host == "codex" else "fixture-ticket", stdout)
                    else:
                        self.assertEqual(output, {})
                elif script == "trace-hook.py":
                    kinds = [call[4] for call in calls if call[:4] == ["--project", "fixture-project", "trace", "record"]]
                    self.assertEqual(kinds, {
                        "SessionStart": ["launch"], "SubagentStart": ["gap"],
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
                if event_name == "SessionStart" and host != "agy":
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
