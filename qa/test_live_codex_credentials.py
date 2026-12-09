"""Exercise the credential boundary of the live QA tools with synthetic files."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import live_agent_trace
import live_agent_turn
import live_agent_workflow
import probe_agent_hooks


class LiveCodexCredentials(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.caller = self.root / ".codex"
        self.caller.mkdir()
        self.files = {"auth.json": b"synthetic-login", "config.toml": b"synthetic-config"}
        for name, contents in self.files.items():
            (self.caller / name).write_bytes(contents)
        self.enterContext(patch.dict(os.environ, {"HOME": str(self.root), "CODEX_HOME": str(self.caller),
                                                 "CODEX_API_KEY": "ambient-codex", "OPENAI_API_KEY": "ambient-openai",
                                                 "TIXOLOGY_QA_CODEX_API_KEY": "qa-exec-only"}, clear=True))

    def check_home(self, env):
        home = Path(env["CODEX_HOME"]).resolve(strict=True)
        self.assertNotEqual(home, self.caller)
        for name, expected in self.files.items():
            self.assertEqual((self.caller / name).read_bytes(), expected)
            self.assertFalse(os.path.lexists(home / name), name)
        self.assertEqual(set(self.files), {p.name for p in self.caller.iterdir()})
        for entry in home.rglob("*"):
            if entry.is_file():
                for marker in (*self.files.values(), b"qa-exec-only", b"ambient-codex", b"ambient-openai"):
                    self.assertNotIn(marker, entry.read_bytes())
        return home

    def check_tool_shell_excludes_key(self, args):
        policy = 'shell_environment_policy.exclude=["CODEX_API_KEY"]'
        self.assertIn(policy, args)
        self.assertEqual(args[args.index(policy) - 1], "-c")

    def test_install_uses_clean_codex_home(self):
        def install_command(args, *, env):
            self.assertTrue(self.check_home(env).is_relative_to(self.root))
            for key in ("OPENAI_API_KEY", "CODEX_API_KEY", "TIXOLOGY_QA_CODEX_API_KEY"):
                self.assertNotIn(key, env)
        env = dict(os.environ)
        with patch.object(live_agent_turn, "command", side_effect=install_command) as command:
            with live_agent_turn.installed(self.root, env, ["codex"]):
                self.check_home(env)
        self.assertEqual(command.call_count, 2)

    def test_hook_probe_uses_clean_codex_home(self):
        class ProbeInspected(Exception):
            pass

        def probe_command(args, *, cwd, env, timeout):
            home = self.check_home(env)
            self.assertTrue(home.is_relative_to(cwd.parent))
            self.assertEqual(env.get("CODEX_API_KEY"), "qa-exec-only")
            self.assertNotIn("OPENAI_API_KEY", env)
            self.assertNotIn("TIXOLOGY_QA_CODEX_API_KEY", env)
            self.assertTrue((home / "hooks.json").is_file())
            self.assertEqual(args[:2], ["codex", "exec"])
            self.check_tool_shell_excludes_key(args)
            raise ProbeInspected

        with patch.object(probe_agent_hooks, "command", side_effect=probe_command):
            with self.assertRaises(ProbeInspected):
                probe_agent_hooks.probe("codex")

    def test_turn_and_trace_pass_only_the_qa_key_to_codex(self):
        class LaunchInspected(Exception):
            pass

        def inspect(args, *, cwd, env, timeout):
            self.assertIn("codex", args)
            self.assertEqual(env.get("CODEX_API_KEY"), "qa-exec-only")
            self.assertNotIn("OPENAI_API_KEY", env)
            self.assertNotIn("TIXOLOGY_QA_CODEX_API_KEY", env)
            self.check_tool_shell_excludes_key(args)
            raise LaunchInspected

        cases = (
            (live_agent_turn, live_agent_turn.agent, ("marker",)),
            (live_agent_trace, live_agent_trace.run_host, ("prompt", "marker", "fixture")),
        )
        for module, launch, args in cases:
            with self.subTest(module=module.__name__):
                with patch.object(module, "command", side_effect=inspect):
                    with self.assertRaises(LaunchInspected):
                        launch("codex", self.root, dict(os.environ), *args)

    def test_workflow_proposer_scopes_the_model_key(self):
        class ProposerInspected(Exception):
            pass

        def inspect(args, *, env, cwd, timeout):
            self.assertIn("codex", args)
            self.assertEqual(env.get("CODEX_API_KEY"), "qa-exec-only")
            self.assertNotIn("OPENAI_API_KEY", env)
            self.assertNotIn("TIXOLOGY_QA_CODEX_API_KEY", env)
            policy = next(arg for arg in args if str(arg).startswith("shell_environment_policy.include_only="))
            self.assertNotIn("CODEX_API_KEY", policy)
            raise ProposerInspected

        with patch.object(live_agent_workflow, "command", side_effect=inspect):
            with self.assertRaises(ProposerInspected):
                live_agent_workflow.run_proposer(self.root, dict(os.environ), {"kind": "fixture"})

    def test_missing_qa_key_stops_before_model_execution(self):
        del os.environ["TIXOLOGY_QA_CODEX_API_KEY"]
        with patch.object(probe_agent_hooks, "command") as command:
            with self.assertRaisesRegex(RuntimeError, "TIXOLOGY_QA_CODEX_API_KEY"):
                probe_agent_hooks.probe("codex")
        command.assert_not_called()

    def test_install_with_default_caller_home(self):
        del os.environ["CODEX_HOME"]
        self.test_install_uses_clean_codex_home()

    def test_hook_probe_with_default_caller_home(self):
        del os.environ["CODEX_HOME"]
        self.test_hook_probe_uses_clean_codex_home()


if __name__ == "__main__":
    unittest.main()
