"""Check the fresh-process replay fixture without a model account."""
from pathlib import Path
import os
import subprocess
import sys
import unittest
from unittest.mock import patch

from workflow_agent_replay import launch, replay


class Replay(unittest.TestCase):
    def test_codex_exit_zero_requires_hook_activity(self):
        events = "hook: SessionStart\nhook: UserPromptSubmit\nhook: PostToolUse\nhook: Stop"
        for lines in ("", "hook: SessionStart", events + "\nhook: Stop Failed"):
            with self.subTest(lines=lines), self.assertRaisesRegex(RuntimeError, "hook"):
                launch([sys.executable, "-c", f"import sys; print({lines!r}, file=sys.stderr)"],
                       check_hooks=True)
        launch([sys.executable, "-c", f"import sys; print({events!r}, file=sys.stderr)"],
               check_hooks=True)

    def test_fixture_is_local_only(self):
        with self.assertRaises(ValueError):
            replay("codex", "https://example.invalid", "/projects/example/tasks/test/workflow/events",
                   {}, 3, b"{}", Path("tix"), {})

    def test_agent_claim_of_success_is_insufficient(self):
        def fake(args, **kwargs):
            self.assertNotIn("TIXOLOGY_SECRET_KEY", kwargs["env"])
            self.assertNotIn("TIXOLOGY_PROFILE", kwargs["env"])
            self.assertNotIn("TIXOLOGY_SESSION_SOCKET", kwargs["env"])
            return subprocess.CompletedProcess(args, 0)
        env = dict(os.environ, TIXOLOGY_PROFILE="parent", TIXOLOGY_SESSION_SOCKET="/not-used")
        with patch("workflow_agent_replay.launch", fake):
            with self.assertRaisesRegex(ValueError, "receipt"):
                replay("claude", "http://127.0.0.1:12345", "/projects/p/tasks/test/workflow/events",
                       {}, 3, b"{}", Path(sys.executable), env)

    def test_exact_receipt_with_disposable_cli(self):
        def fake(args, **kwargs):
            self.assertEqual(kwargs.pop("check_hooks"), host == "codex")
            return subprocess.run([sys.executable, "replay.py"], check=True, **kwargs)
        with self.subTest("isolated"), patch("workflow_agent_replay.launch", fake):
            from tempfile import TemporaryDirectory
            with TemporaryDirectory() as tmp:
                cli = Path(tmp) / "tix"
                cli.write_text(f"""#!{sys.executable}
import sys,os
assert os.getenv('TIXOLOGY_SECRET_KEY') == f'{{3:064x}}'
assert sys.argv[1:5] == ['--origin','http://127.0.0.1:12345','--project','p']
assert sys.argv[5:] == ['request','POST','/tasks/test/workflow/events','--json','-']
assert sys.stdin.read() == '{{"expected_sequence":2}}'
print('{{"event_id":"one"}}')
""")
                cli.chmod(0o700)
                for host in ("codex", "claude"):
                    replay(host, "http://127.0.0.1:12345", "/projects/p/tasks/test/workflow/events",
                           {"expected_sequence": 2}, 3, b'{"event_id":"one"}', cli, os.environ)
                host = "codex"
                with self.assertRaisesRegex(ValueError, "receipt"):
                    replay("codex", "http://127.0.0.1:12345", "/projects/p/tasks/test/workflow/events",
                           {"expected_sequence": 2}, 3, b'{"event_id":"other"}', cli, os.environ)

    def test_agy_has_only_the_fixture_command(self):
        import json
        def fake(args, **kwargs):
            settings = json.loads(args[args.index("--settings") + 1])
            self.assertEqual(settings, {"permissions": {"allow": ["command(python3 replay.py)"]}})
            (kwargs["cwd"] / "receipt").write_bytes(b"{}")
        with patch("workflow_agent_replay.launch", fake):
            replay("agy", "http://127.0.0.1:12345", "/projects/p/tasks/test/workflow/events",
                   {}, 3, b"{}", Path(sys.executable), os.environ)

    def test_local_executable_and_no_receipt_on_failed_command(self):
        from tempfile import TemporaryDirectory
        def fake(args, **kwargs):
            root = kwargs["cwd"]
            result = subprocess.run([sys.executable, "replay.py"], cwd=root, env=kwargs["env"],
                                    capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual((root / "called").read_text(), str(root.resolve()))
            self.assertFalse((root / "receipt").exists())
        with TemporaryDirectory() as temp, patch("workflow_agent_replay.launch", fake):
            cli = Path(temp) / "tix"
            cli.write_text(f"""#!{sys.executable}
from pathlib import Path
Path("called").write_text(str(Path(__file__).resolve().parent))
print("partial")
raise SystemExit(1)
""")
            cli.chmod(0o700)
            with self.assertRaisesRegex(ValueError, "receipt"):
                replay("agy", "http://127.0.0.1:12345", "/projects/p/tasks/test/workflow/events",
                       {}, 3, b"{}", cli, os.environ)
