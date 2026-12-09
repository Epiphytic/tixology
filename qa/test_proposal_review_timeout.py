"""Check the proposal reviewer upgrade on a disposable listener."""
from pathlib import Path
import ast
import json
import os
import re
import runpy
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[1]
INSTALL = REPO / "deploy/native-pool/install-review-timeout.py"
PREDECESSOR = REPO / "qa/fixtures/native-pool/review-timeout-predecessor.py"
PREFIX = b"import json, os, subprocess\nROLE = 'tix'\n"
SUFFIX = b"\n# Other listener code.\n"
CHILD = """
import pathlib, signal, sys, time
if len(sys.argv) > 2:
    signal.signal(signal.SIGTERM, signal.SIG_DFL)
root = pathlib.Path(sys.argv[1])
(root / 'ready').touch()
deadline = time.monotonic() + 8
while time.monotonic() < deadline:
    if (root / 'challenge').exists():
        (root / 'response').touch()
    if (root / 'stop').exists():
        (root / 'stopped').touch()
        break
    time.sleep(0.01)
"""
REVIEWER = """
import signal, subprocess, sys, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
root, inherit = sys.argv[2:]
if inherit == 'escaped':
    child = subprocess.Popen([sys.executable, '-c', sys.argv[1], root, 'term'], start_new_session=True)
    def retire(*_):
        child.terminate()
        child.wait(timeout=0.5)
        sys.exit(0)
    signal.signal(signal.SIGTERM, retire)
    time.sleep(15)

if inherit == 'inherit':
    subprocess.Popen([sys.executable, '-c', sys.argv[1], root])
else:
    subprocess.Popen([sys.executable, '-c', sys.argv[1], root],
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(15)
"""


class UpgradeTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.listener = self.root / "listener.py"
        self.original = PREFIX + PREDECESSOR.read_bytes() + SUFFIX
        self.listener.write_bytes(self.original)
        self.listener.chmod(0o600)
        self.role = self.root / "tix"
        self.role.mkdir()
        self.decision = self.role / "proposal.decision.json"
        self.decision.write_bytes(b'{"decision":"approve","reason":"prior decision"}')

    def install(self):
        return subprocess.run([sys.executable, INSTALL, self.root], capture_output=True, text=True)

    def upgraded(self):
        result = self.install()
        self.assertEqual(result.returncode, 0, result.stderr)
        return self.listener.read_bytes()

    def test_upgrade_preserves_other_code_and_role_data_and_is_idempotent(self):
        installed = self.upgraded()
        self.assertTrue(installed.startswith(PREFIX))
        self.assertTrue(installed.endswith(SUFFIX))
        self.assertNotEqual(installed, self.original)
        self.assertEqual(self.listener.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.decision.read_bytes(), b'{"decision":"approve","reason":"prior decision"}')
        backups = list(self.root.glob("review-timeout-backup-*/listener.py"))
        self.assertEqual(len(backups), 1)
        self.assertEqual(backups[0].read_bytes(), self.original)
        before = self.listener.stat()
        self.assertEqual(self.upgraded(), installed)
        self.assertEqual(self.listener.stat().st_ino, before.st_ino)
        self.assertEqual(list(self.root.glob("review-timeout-backup-*/listener.py")), backups)

    def test_first_upgrade_is_supported_and_its_drift_is_rejected(self):
        installer = runpy.run_path(str(INSTALL))
        previous = self.original.replace(installer["OLD"], installer["FIRST_UPGRADE"]).replace(
            installer["OLD_OUTPUT"], installer["NEW_OUTPUT"]
        )
        drift = previous.replace(b"timeout=240", b"timeout=241")
        self.listener.write_bytes(drift)
        self.assertNotEqual(self.install().returncode, 0)
        self.assertEqual(self.listener.read_bytes(), drift)
        self.assertFalse(list(self.root.glob("review-timeout-backup-*")))

        self.listener.write_bytes(previous)
        corrected = self.upgraded()
        self.assertIn(b"os.killpg(process.pid, signal.SIGTERM)", corrected)
        self.assertEqual(self.upgraded(), corrected)
        backups = list(self.root.glob("review-timeout-backup-*/listener.py"))
        self.assertEqual([backup.read_bytes() for backup in backups], [previous])

    def test_drift_is_rejected_without_writes(self):
        drift = self.original.replace(b"timeout=240", b"timeout=241")
        self.listener.write_bytes(drift)
        result = self.install()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unsupported assess", result.stderr)
        self.assertEqual(self.listener.read_bytes(), drift)
        self.assertFalse(list(self.root.glob("review-timeout-backup-*")))

    def check_timeout(self, source, *, repaired, escaped=False):
        source = source.replace(b"timeout=240", b"timeout=1.5")
        scope = {}
        exec(compile(source, str(self.listener), "exec"), scope)
        assess = scope["assess"]
        popen = subprocess.Popen
        executable = self.root / "fake-reviewer"
        executable.write_text(f"#!{sys.executable}\n" + REVIEWER)
        executable.chmod(0o700)
        unrelated = popen([sys.executable, "-c", "import time; time.sleep(15)"],
                          start_new_session=True)
        self.addCleanup(unrelated.wait, timeout=3)
        self.addCleanup(unrelated.kill)

        def fake_reviewer(args, **kwargs):
            self.assertEqual(Path(args[0]).name, "claude")
            self.assertEqual(kwargs.get("start_new_session", False), repaired)
            inherit = "escaped" if escaped else "inherit" if repaired else "redirect"
            return popen([executable, CHILD, str(self.root), inherit],
                         **(kwargs | {"cwd": self.root, "env": {}}))

        start = time.monotonic()
        try:
            with patch.object(subprocess, "Popen", fake_reviewer):
                with self.assertRaises(subprocess.TimeoutExpired):
                    assess({"id": "timeout"}, {})
            self.assertLess(time.monotonic() - start, 4)
            self.assertTrue((self.root / "ready").exists())
            (self.root / "challenge").touch()
            deadline = time.monotonic() + 0.4
            while not (self.root / "response").exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual((self.root / "response").exists(), not repaired)
            self.assertIsNone(unrelated.poll())
        finally:
            (self.root / "stop").touch()
            if not repaired and (self.root / "ready").exists():
                deadline = time.monotonic() + 1
                while not (self.root / "stopped").exists() and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue((self.root / "stopped").exists())

        return assess

    def test_predecessor_leaves_child_active(self):
        self.check_timeout(self.original, repaired=False)

    def test_term_allows_reviewer_to_retire_escaped_child(self):
        self.check_timeout(self.upgraded(), repaired=True, escaped=True)

    def test_zombie_group_permission_error_preserves_timeout_with_escaped_pipe(self):
        source = self.upgraded().replace(b"timeout=240", b"timeout=1.5")
        scope = {}
        exec(compile(source, str(self.listener), "exec"), scope)
        popen = subprocess.Popen
        child_source = "import time; time.sleep(5)"
        escaped = popen([sys.executable, "-c", child_source], start_new_session=True)
        self.addCleanup(escaped.wait, timeout=3)
        self.addCleanup(escaped.kill)
        leaders = []
        signals = []

        def launch(args, **kwargs):
            code = ("import subprocess, sys; "
                    "subprocess.Popen([sys.executable, '-c', sys.argv[1]], start_new_session=True)")
            leader = popen([sys.executable, "-c", code, child_source],
                           **(kwargs | {"cwd": self.root, "env": {}}))
            leaders.append(leader)
            return leader

        def zombie_group(group, sent_signal):
            self.assertEqual(group, leaders[0].pid)
            signals.append(sent_signal)
            raise PermissionError("zombie group")

        start = time.monotonic()
        with patch.object(subprocess, "Popen", launch), patch.object(os, "killpg", zombie_group):
            with self.assertRaises(subprocess.TimeoutExpired):
                scope["assess"]({"id": "zombie"}, {})
        self.assertLess(time.monotonic() - start, 4)
        self.assertIsNotNone(leaders[0].returncode)
        self.assertIsNone(escaped.poll())
        self.assertEqual(signals, [signal.SIGTERM, signal.SIGKILL])

    def test_timeout_retires_pipe_holding_child_and_preserves_later_verdict(self):
        assess = self.check_timeout(self.upgraded(), repaired=True)
        popen = subprocess.Popen
        verdict = {"decision": "approve", "reason": "Independent evidence agrees.", "extra": 42}

        def reviewer_output(output):
            def launch(args, **kwargs):
                return popen([sys.executable, "-c", "import sys; sys.stdin.read(); print(sys.argv[1])", output],
                             **(kwargs | {"cwd": self.root, "env": {}}))
            return launch

        for invalid in ("", "{", '{"decision":"approve","reason":""}'):
            with self.subTest(output=invalid), patch.object(subprocess, "Popen", reviewer_output(invalid)):
                result = assess({"id": "invalid"}, {})
                self.assertEqual(result["decision"], "defer")
                self.assertTrue(result["retry"])

        with patch.object(subprocess, "Popen", reviewer_output(
            ' ```json\n{"decision":"approve","reason":"Independent evidence agrees.","extra":42}\n``` '
        )):
            self.assertEqual(assess({"id": "subsequent"}, {}), verdict)


    @unittest.skipUnless(os.environ.get("NATIVE_POOL_LISTENER"), "requires a copy of the supported listener")
    def test_listener_can_review_later_without_approving_timeout(self):
        source = Path(os.environ["NATIVE_POOL_LISTENER"]).read_bytes()
        self.listener.write_bytes(source)
        upgraded = self.upgraded()
        parsed = ast.parse(upgraded.replace(b"timeout=240", b"timeout=1.5"))
        functions = [node for node in parsed.body if isinstance(node, ast.FunctionDef)
                     and node.name in {"assess", "run", "settle_tix"}]
        functions = compile(ast.Module(body=functions, type_ignores=[]), str(self.listener), "exec")
        executable = self.root / "fake-reviewer"
        executable.write_text(f"#!{sys.executable}\n" + REVIEWER)
        executable.chmod(0o700)
        popen = subprocess.Popen

        for role in ("tix", "ontology"):
            with self.subTest(role=role):
                role_dir = self.root / role
                role_dir.mkdir(exist_ok=True)
                work = role_dir / "fake-reviewer-state"
                work.mkdir()
                pending = {"id": "fresh-proposal", "outcome": "pending", "proposer": "other"}
                calls = []
                events = []
                approvals = []

                def cli(*args, checked=True):
                    if args[:2] == ("approvals", "list"):
                        return {"proposals": [{"id": "fresh-proposal"}]}
                    if args[:2] == ("approvals", "show"):
                        return dict(pending)
                    self.assertEqual(args, ("approve", "fresh-proposal"))
                    approvals.append(args[1])
                    pending["outcome"] = "approved"
                    return {}

                def launch(args, **kwargs):
                    calls.append(args)
                    if len(calls) == 1:
                        command = [executable, CHILD, str(work), "inherit"]
                    else:
                        command = [sys.executable, "-c", "import sys; sys.stdin.read(); print(sys.argv[1])",
                                   json.dumps({"decision": "approve", "reason": "verified"})]
                    return popen(command, **(kwargs | {"cwd": work, "env": {}}))

                def sleep(_):
                    if len(calls) == 1:
                        self.assertTrue((work / "ready").is_file())
                        self.assertFalse(approvals)
                        self.assertFalse((role_dir / "fresh-proposal.decision.json").exists())
                        self.assertIn(("listener_error", {"error": "TimeoutExpired"}), events)
                    else:
                        (role_dir / "stop").touch()

                decision = role_dir / "fresh-proposal.decision.json"

                scope = dict(ROOT=role_dir, ROLE=role, REPO_AUTHOR="repo", TASK_PREFIX="/task/",
                             cli=cli, event=lambda name, **data: events.append((name, data)),
                             structural=lambda _: ({"fixture": True}, None),
                             time=type("FixtureClock", (), {"sleep": staticmethod(sleep)}),
                             json=json, os=os, re=re, subprocess=subprocess)
                exec(functions, scope)
                try:
                    with patch.object(subprocess, "Popen", launch):
                        scope["run"]()
                    self.assertEqual(approvals, ["fresh-proposal"])
                    self.assertEqual(pending["outcome"], "approved")
                    self.assertEqual(scope["json"].loads(decision.read_bytes())["reason"], "verified")
                finally:
                    (work / "stop").touch()


if __name__ == "__main__":
    unittest.main()
