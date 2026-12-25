import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import subscription as s


class SubscriptionTests(unittest.TestCase):
    def test_no_api_fallback(self):
        with patch.dict(os.environ, OPENAI_API_KEY="secret", SSH_AUTH_SOCK="sock"):
            self.assertEqual(set(s.model_env()), {"PATH", "HOME", "USER"})
        with patch.object(s, "local", return_value=b"Logged in using an API key") as cmd:
            with self.assertRaises(ValueError):
                s.infer("chosen", b"hello")
            self.assertEqual(cmd.call_count, 1)

    def test_no_export_outside_module(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "fixture.py").write_text("pass")
            (root / "link.py").symlink_to("fixture.py")
            for name in ("../fixture.py", "link.py", ".env", "/tmp/foo.py", "-x.py"):
                with self.assertRaises(ValueError):
                    s.source(root, name)
            self.assertEqual(s.source(root, "fixture.py"), b"pass")

    def test_runner(self):
        for wrong in ("latest", "f"*64+";echo"):
            with self.assertRaises(ValueError):
                s.runner(wrong)
        command = s.runner("f"*64)
        for flag in ("--network=none", "--cap-drop=all", "--read-only", "--rm",
                     "--pull=never", "--user=ubuntu", "--security-opt=no-new-privileges"):
            self.assertIn(flag, command)
        self.assertNotIn("--volume", command)
        self.assertNotIn("--env", command)

    def test_changed_generation_stops_export(self):
        with patch.object(s, "check", side_effect=[None, ValueError("changed")]), \
                patch.object(s, "infer", return_value=b"READY"), \
                patch.object(s, "dispatch") as dispatch:
            with self.assertRaises(ValueError):
                s.pilot("ticket", "model", "worker", "f"*64, ["fixture.py"], {})
            dispatch.assert_not_called()

    def test_propose_does_not_send_ambient_files(self):
        with patch.object(s, "check"), \
                patch.object(s, "source", return_value=b"selected") as selected, \
                patch.object(s, "infer", return_value=b"proposed") as infer:
            self.assertEqual(s.propose("ticket", "model", ["test_fixture.py"], "fix", {}), b"proposed")
            selected.assert_called_once_with(s.HERE, "test_fixture.py")
            self.assertIn(b"selected", infer.call_args.args[1])

    def test_remote_requires_nonempty_suite(self):
        self.assertIn("countTestCases", s.runner("a"*64)[-1])

    def test_policy_precedes_model_and_rechecks_expiry(self):
        record = dict(user="u", tenant="dev", task="t", expires=90, revision=2, generation="g")
        policy = dict(record, provider="codex", model="approved", host="local", capacity=1)
        with patch.object(s, "claim", return_value=record), patch.object(s, "infer", return_value=b"READY") as infer, \
                patch.object(s, "dispatch", return_value="digest"), patch("time.time", side_effect=[1, 1, 2, 100]):
            with self.assertRaises(ValueError):
                s.pilot("t", "wrong", "worker", "a"*64, [], policy)
            infer.assert_not_called()
            with self.assertRaises(ValueError):
                s.pilot("t", "approved", "worker", "a"*64, [], policy)

    def test_limit(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "big.py").write_bytes(b"x" * (s.LIMIT + 1))
            with self.assertRaises(ValueError):
                s.source(root, "big.py")

    def test_preflight_before_allocation(self):
        with patch.object(s, "check") as gate, patch.object(s, "infer", return_value=b"READY"):
            s.preflight("t", "model", {})
            self.assertEqual(gate.call_count, 2)


class InferTests(unittest.TestCase):
    @patch.object(s, "local", side_effect=[b"Logged in using ChatGPT", b"READY"])
    def test_infer_disables_tools_and_pins_model(self, local):
        self.assertEqual(s.infer("chosen-model", b"hello"), b"READY")
        self.assertEqual(local.call_count, 2)
        self.assertEqual(local.call_args_list[0].args, ("codex", "login", "status"))
        args = local.call_args.args
        self.assertEqual(args[:2], ("codex", "exec"))
        pairs = list(zip(args, args[1:]))
        self.assertIn(("--model", "chosen-model"), pairs)
        self.assertIn(("-c", 'forced_login_method="chatgpt"'), pairs)
        for feature in ("shell_tool", "unified_exec", "hooks", "plugins"):
            with self.subTest(feature=feature):
                self.assertIn(("--disable", feature), pairs)


class RustTests(unittest.TestCase):
    def test_rust_source(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            src = root / "crates/demo/src"
            src.mkdir(parents=True)
            (src / "lib.rs").write_bytes(b"fn main() {}")
            (src / "lib.txt").touch()
            (src / "dir.rs").mkdir()
            (src / "link.rs").symlink_to("lib.rs")
            (root / "crates/link").symlink_to("demo")
            (root / "outside.rs").touch()
            name = "crates/demo/src/lib.rs"
            self.assertEqual(s.rust_source(root, name), b"fn main() {}")
            for bad in ("outside.rs", str(root / name), "crates/demo/../demo/src/lib.rs",
                        "crates/link/src/lib.rs", "crates/demo/src/link.rs",
                        "crates/demo/src/lib.txt", "crates/demo/src/dir.rs"):
                with self.subTest(name=bad), self.assertRaises(ValueError):
                    s.rust_source(root, bad)

    def test_rust_runner(self):
        command = s.runner("a"*64, rust=True)
        self.assertIn("--network=none", command)
        for arg in command[:-1]:
            self.assertFalse(arg.startswith(("-v", "--volume", "--mount")), arg)
        script = command[-1]
        self.assertIn("rustc --test", script)
        self.assertIn("grep -Eq", script)

    def test_rust_result_requires_a_pass(self):
        import subprocess
        command = s.runner("a"*64, rust=True)[-1].split(" && ")[-1]
        with tempfile.TemporaryDirectory() as root:
            for n in (0, 1, 23):
                Path(root, "results").write_text(
                    f"test result: ok. {n} passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s\n")
                result = subprocess.run(["sh", "-c", command], cwd=root)
                self.assertEqual(result.returncode == 0, n > 0)

    def test_single_rust_file(self):
        with self.assertRaises(ValueError):
            s.dispatch("pilot", "a"*64, ["one.py"], "/dev/null", rust_test="crates/demo/lib.rs")
