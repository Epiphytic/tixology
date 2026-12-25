import json
import os
import subprocess
import unittest
from unittest.mock import patch

import harness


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

    def test_timeout_and_pinned_model_mismatch(self):
        with patch("subprocess.run", side_effect=[result(LOGIN), subprocess.TimeoutExpired("claude", 90)]):
            with self.assertRaisesRegex(ValueError, "^turn_failed$"):
                harness.claude_turn("opus", b"hello")
        with patch("subprocess.run", side_effect=[result(LOGIN), result(TURN)]):
            with self.assertRaisesRegex(ValueError, "^unexpected_model$"):
                harness.claude_turn("claude-opus-5-5", b"hello")


class NeonReadiness(unittest.TestCase):
    def setUp(self):
        import pwd
        home = pwd.getpwuid(os.getuid()).pw_dir
        env = patch.dict(os.environ, HOME=home)
        env.start()
        self.addCleanup(env.stop)

    @patch("subprocess.run")
    def test_wrong_home(self, run):
        with patch.dict(os.environ, HOME=""), self.assertRaisesRegex(ValueError, "^native_probe_failed$"):
            harness.neon_ready(self.model)
        run.assert_not_called()

    model = "gemini-4-neon-high"
    policy = {"provider": "antigravity", "mode": "native"}
    success = dict(status="SUCCESS", response="READY\n", num_turns=1)

    @patch("subprocess.run")
    def test_native_probe(self, run):
        run.return_value = result(self.success)
        with patch.dict(os.environ, {"GOOGLE_API_KEY": "unused", "CLOUDSDK_CONFIG": "unused"}):
            harness.neon_ready(self.model)
        self.assertEqual(run.call_count, 1)
        argv = run.call_args.args[0]
        self.assertEqual(argv[0], "agy")
        for flag in ("--sandbox", "--no-server", "--mode", self.model):
            self.assertIn(flag, argv)
        for flag, value in (("--model", self.model), ("--mode", "plan"), ("--output-format", "json")):
            self.assertEqual(argv[argv.index(flag)+1], value)
        self.assertEqual(json.loads(argv[argv.index("--settings")+1]),
                         dict(modelProvider="", useG1Credits=False, agentMode=""))
        opts = run.call_args.kwargs
        self.assertEqual(set(opts["env"]), {"HOME", "USER", "PATH"})
        self.assertFalse(os.path.exists(opts["cwd"]))
        self.assertEqual(opts["stdin"], subprocess.DEVNULL)

    @patch("subprocess.run")
    def test_logout_and_unexpected_output(self, run):
        for bad in (dict(self.success, status="ERROR"), dict(self.success, response="wrong"),
                    dict(self.success, num_turns=2), None):
            run.return_value = result(bad)
            with self.assertRaisesRegex(ValueError, "^native_probe_failed$"):
                harness.neon_ready(self.model)
        run.return_value = subprocess.CompletedProcess([], 1, b"logged out", b"private")
        with self.assertRaisesRegex(ValueError, "^native_probe_failed$"):
            harness.neon_ready(self.model)

    @patch("subprocess.run")
    def test_probe_errors_are_bounded(self, run):
        run.side_effect = [FileNotFoundError(), subprocess.TimeoutExpired("agy", 60),
                           subprocess.CompletedProcess([], 0, b"private")]
        for _ in range(3):
            with self.assertRaisesRegex(ValueError, "^native_probe_failed$"):
                harness.neon_ready(self.model)

    orchestrator = "gemini-pro-orchestrator-neon"

    def stream(self, reply, step="agent_response"):
        events = [dict(event="init"),
                  dict(event="step_update", step_update=dict(step_type="user_input", state="DONE")),
                  dict(event="step_update", step_update=dict(step_type=step, state="ACTIVE")),
                  dict(event="step_update", step_update=dict(step_type=step, state="DONE")),
                  dict(event="result", result=reply)]
        return subprocess.CompletedProcess([], 0, b"\n".join(json.dumps(e).encode() for e in events))

    @patch("subprocess.run")
    def test_orchestrator_proposal(self, run):
        reply = dict(self.success, response="pass")
        run.return_value = self.stream(reply)
        answer = harness.orchestrator_turn(self.orchestrator, b"selected")
        self.assertEqual(answer, b"pass")
        argv = run.call_args.args[0]
        self.assertEqual(argv[argv.index("--mode")+1], "auto")
        self.assertIn("--sandbox", argv)
        self.assertIn("--disable-slash-commands", argv)
        self.assertNotIn("--dangerously-skip-permissions", argv)
        self.assertNotIn("selected", str(argv))
        opts = run.call_args.kwargs
        self.assertIn("selected", json.loads(opts["input"])["message"]["content"])
        self.assertEqual(set(opts["env"]), {"HOME", "PATH", "USER"})
        self.assertFalse(os.path.exists(opts["cwd"]))

    @patch("subprocess.run")
    def test_invalid_stream(self, run):
        for change in [dict(status="ERROR"), dict(response=" "), dict(num_turns=2),
                       dict(response="a"*65537), dict(denied_actions=["tool"]), dict(finished_reason="error")]:
            run.return_value = self.stream(dict(self.success, **change))
            with self.assertRaisesRegex(ValueError, "^turn_failed$"):
                harness.orchestrator_turn(self.orchestrator, b"prompt")

    @patch("subprocess.run")
    def test_reject_unexpected_steps_and_partial_streams(self, run):
        for raw in (self.stream(self.success, "run_command").stdout,
                    self.stream(self.success).stdout.replace(b"\"DONE\"", b"\"ACTIVE\"", 1),
                    self.stream(self.success).stdout.replace(b"\"DONE\"", b"\"ACTIVE\""),
                    self.stream(self.success, "unknown").stdout,
                    result(dict(event="result", result=self.success)).stdout,
                    b'{"event":"init"}', b'{"event":"unknown"}'):
            with self.subTest(raw=raw), self.assertRaisesRegex(ValueError, "^turn_failed$"):
                run.return_value = subprocess.CompletedProcess([], 0, raw)
                harness.orchestrator_turn(self.orchestrator, b"prompt")
