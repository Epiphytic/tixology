import json
import os
import subprocess
import unittest
from unittest.mock import patch

import harness
import placement


def result(data):
    return subprocess.CompletedProcess([], 0, json.dumps(data).encode())


LOGIN = {"loggedIn": True, "authMethod": "claude.ai", "apiProvider": "firstParty"}
TURN = {"is_error": False, "modelUsage": {"claude-opus-5-6": {}}, "result": "READY"}


class NativeClaudeTests(unittest.TestCase):
    @patch("subprocess.run")
    def test_claude_missing_sign_in(self, run):
        run.return_value.returncode = 1
        run.return_value.stdout = b'{"loggedIn":false}'
        with self.assertRaisesRegex(ValueError, "^login_required$"):
            harness.claude_turn("opus", b"test")
        run.assert_called_once()

    @patch("subprocess.run")
    def test_claude_rejects_api_key(self, run):
        run.return_value = result(dict(LOGIN, authMethod="api_key"))
        with self.assertRaisesRegex(ValueError, "^login_required$"):
            harness.claude_turn("opus", b"test")
        run.assert_called_once()

    def test_native_only_isolation(self):
        with patch.dict(os.environ, ANTHROPIC_API_KEY="a", CLAUDE_CONFIG_DIR="other",
                        CLAUDE_CODE_USE_BEDROCK="1", CLAUDE_CODE_OAUTH_TOKEN="token"), \
                patch("subprocess.run", side_effect=[result(LOGIN), result(TURN)]) as run:
            self.assertEqual(harness.claude_turn("opus", b"hello"), b"READY")
            for call in run.call_args_list:
                self.assertEqual(set(call.kwargs["env"]), {"HOME", "USER", "PATH"})
                self.assertNotEqual(call.kwargs["cwd"], os.getcwd())
            argv = run.call_args.args[0]
            for flag in ("--safe-mode", "--restricted", "--no-session-persistence", "--strict-mcp-config"):
                self.assertIn(flag, argv)
            self.assertEqual(argv[argv.index("--tools")+1], "")
            self.assertEqual(run.call_args.kwargs["input"], b"hello")

    def test_no_substitution_or_fallback(self):
        for bad in (dict(TURN, is_error=True), dict(TURN, modelUsage={"claude-sonnet": {}}),
                    dict(TURN, modelUsage={}), {}):
            with patch("subprocess.run", side_effect=[result(LOGIN), result(bad)]) as run:
                with self.assertRaises(ValueError):
                    harness.claude_turn("opus", b"hello")
                self.assertEqual(run.call_count, 2)

    def test_placement(self):
        claim = dict(user="worker", tenant="dev", task="task", generation="g", expires=100,
                     provider="claude", host="local", model="opus")
        policy = dict(claim, capacity=1)
        self.assertEqual(placement.admit(policy, claim, now=1, active=0), "local")
        for change in [dict(provider="codex"), dict(host="remote"), dict(provider="bedrock")]:
            with self.assertRaises(ValueError):
                placement.admit(policy, claim | change, now=1, active=0)

    def test_policy_selects_runtime_without_fallback(self):
        import subscription
        with patch.object(subscription, "check"), patch.object(subscription, "infer") as codex, \
                patch("harness.claude_turn", side_effect=ValueError("login_required")):
            with self.assertRaisesRegex(ValueError, "^login_required$"):
                subscription.preflight("ticket", "opus", {"provider": "claude"})
            codex.assert_not_called()

    def test_api_and_cloud_selection_do_not_use_subscription(self):
        import subscription
        for mode in ("api", "cloud"):
            with patch("subprocess.run") as run:
                with self.assertRaisesRegex(ValueError, "^unsupported_mode$"):
                    subscription.turn("opus", b"prompt", {"provider": "claude", "mode": mode})
                run.assert_not_called()

    def test_timeout_and_pinned_model_mismatch(self):
        with patch("subprocess.run", side_effect=[result(LOGIN), subprocess.TimeoutExpired("claude", 90)]):
            with self.assertRaisesRegex(ValueError, "^turn_failed$"):
                harness.claude_turn("opus", b"hello")
        with patch("subprocess.run", side_effect=[result(LOGIN), result(TURN)]):
            with self.assertRaisesRegex(ValueError, "^unexpected_model$"):
                harness.claude_turn("claude-opus-5-5", b"hello")

    def test_allocation_requires_codex(self):
        import subscription
        with patch.object(subscription, "check"), patch.object(subscription, "probe") as probe:
            with self.assertRaisesRegex(ValueError, "^unsupported_mode$"):
                subscription.allocate("ticket", "opus", {"provider": "claude"})
            probe.assert_not_called()

    def test_policy_errors_are_public_and_bounded(self):
        import subscription
        with patch.object(subscription, "claim", return_value={"revision": 1}):
            with self.assertRaises(ValueError):
                subscription.check("ticket", "opus", {"revision": 1, "capacity": 1})
        self.assertEqual(subscription.public_reason(ValueError("unsupported_mode")), "unsupported_mode")
