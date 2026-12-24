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

    @patch("subscription.check")
    @patch("subprocess.run")
    def test_native_probe(self, run, check):
        import subscription
        run.return_value = result(self.success)
        with patch.dict(os.environ, {"GOOGLE_API_KEY": "unused", "CLOUDSDK_CONFIG": "unused"}):
            subscription.preflight("ticket", self.model, self.policy)
        self.assertEqual(check.call_count, 2)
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

    @patch("subscription.check")
    @patch("subprocess.run")
    def test_no_proposals_api_fallback_or_allocation(self, run, check):
        import subscription
        with self.assertRaises(ValueError):
            subscription.turn(self.model, b"prompt", self.policy)
        with self.assertRaises(ValueError):
            subscription.allocate("ticket", self.model, self.policy)
        for mode, model in [("api", self.model), ("native", "auto"), ("cloud", self.model)]:
            with self.assertRaises(ValueError):
                subscription.preflight("ticket", model, dict(self.policy, mode=mode))
        with patch("subscription.source", return_value=b"pass"), self.assertRaises(ValueError):
            subscription.propose("ticket", self.model, ["x.py"], "test", self.policy)
        for model in ("gemini-4-neon", "gemini-pro-orchestrator"):
            with self.assertRaises(ValueError):
                subscription.preflight("ticket", model, self.policy)
        run.assert_not_called()

    @patch("subscription.check")
    @patch("subprocess.run")
    def test_expiry_logout_and_unexpected_output(self, run, check):
        import subscription
        for bad in (dict(self.success, status="ERROR"), dict(self.success, response="wrong"),
                    dict(self.success, num_turns=2), None):
            run.return_value = result(bad)
            with self.assertRaisesRegex(ValueError, "^native_probe_failed$"):
                subscription.preflight("ticket", self.model, self.policy)
        run.return_value = subprocess.CompletedProcess([], 1, b"logged out", b"private")
        with self.assertRaisesRegex(ValueError, "^native_probe_failed$"):
            subscription.preflight("ticket", self.model, self.policy)
        run.return_value = result(self.success)
        check.side_effect = [None, ValueError("expired")]
        with self.assertRaisesRegex(ValueError, "expired"):
            subscription.preflight("ticket", self.model, self.policy)

    def test_identity(self):
        claim = dict(user="one", tenant="tenant", task="t", generation="1", host="local",
                     provider="antigravity", model=self.model, expires=10)
        policy = dict(claim, capacity=1)
        self.assertEqual(placement.admit(policy, claim, now=1, active=0), "local")
        for change in (dict(user="two"), dict(tenant="other"), dict(host="remote")):
            with self.assertRaises(ValueError):
                placement.admit(policy, dict(claim, **change), now=1, active=0)

    @patch("subscription.check")
    @patch("subscription.dispatch")
    @patch("subprocess.run")
    def test_readiness_cannot_admit_remote_execution(self, run, dispatch, check):
        import subscription
        run.return_value = result(self.success)
        with self.assertRaises(ValueError):
            subscription.pilot("ticket", self.model, "host", "image", [], self.policy)
        dispatch.assert_not_called()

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

    @patch("subscription.check")
    @patch("subprocess.run")
    def test_orchestrator_proposal(self, run, check):
        import subscription
        reply = dict(self.success, response="pass")
        run.return_value = self.stream(reply)
        with patch("subscription.source", return_value=b"selected"):
            answer = subscription.propose("ticket", self.orchestrator, ["x.py"], "fix", self.policy)
        self.assertEqual(answer, b"pass")
        self.assertEqual(check.call_count, 2)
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

    @patch("subscription.check")
    @patch("subprocess.run")
    def test_existing_build_only_host(self, run, check):
        import subscription
        run.side_effect = [result(self.success), subprocess.CompletedProcess([], 0)]
        with patch.dict(os.environ, GOOGLE_API_KEY="secret", SSH_AUTH_SOCK="socket"):
            subscription.pilot("ticket", self.orchestrator, "worker", "a"*64,
                               ["test_placement.py"], self.policy)
        self.assertEqual(check.call_count, 3)
        self.assertEqual(run.call_args.args[0][0], "ssh")
        self.assertEqual(set(run.call_args.kwargs["env"]), {"HOME", "PATH", "USER"})

    @patch("subprocess.run")
    def test_no_permission_escalation(self, run):
        import subscription
        for extra in (dict(permissions=["read"]), dict(dangerously_skip_permissions=True)):
            with self.assertRaises(ValueError):
                subscription.turn(self.orchestrator, b"prompt", dict(self.policy, **extra))
        run.assert_not_called()

    @patch("subprocess.run")
    def test_invalid_stream(self, run):
        import subscription
        for change in [dict(status="ERROR"), dict(response=" "), dict(num_turns=2),
                       dict(response="a"*65537), dict(denied_actions=["tool"]), dict(finished_reason="error")]:
            run.return_value = self.stream(dict(self.success, **change))
            with self.assertRaisesRegex(ValueError, "^turn_failed$"):
                subscription.turn(self.orchestrator, b"prompt", self.policy)

    @patch("subprocess.run")
    def test_reject_unexpected_steps_and_partial_streams(self, run):
        import subscription
        for raw in (self.stream(self.success, "run_command").stdout,
                    self.stream(self.success).stdout.replace(b"\"DONE\"", b"\"ACTIVE\"", 1),
                    self.stream(self.success).stdout.replace(b"\"DONE\"", b"\"ACTIVE\""),
                    self.stream(self.success, "unknown").stdout,
                    result(dict(event="result", result=self.success)).stdout,
                    b'{"event":"init"}', b'{"event":"unknown"}'):
            with self.subTest(raw=raw), self.assertRaisesRegex(ValueError, "^turn_failed$"):
                run.return_value = subprocess.CompletedProcess([], 0, raw)
                subscription.turn(self.orchestrator, b"prompt", self.policy)
