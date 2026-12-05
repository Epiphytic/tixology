"""Verify fail-closed fixture launches without calling Security.framework."""

from pathlib import Path
from types import SimpleNamespace
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

from live_agent_turn import fixture
from macos_keychain import run_native


class FixtureKeychain(unittest.TestCase):
    def test_cli_starts_only_with_existing_private_keychain_and_interaction_disabled(self):
        class StopFixture(Exception):
            pass

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            fixture_paths = []

            def prepare(args, **options):
                path = Path(args[-1])
                self.assertTrue(path.is_relative_to(root))
                self.assertEqual(path.parent.stat().st_mode & 0o777, 0o700)
                self.assertFalse(path.exists())
                path.touch(mode=0o600)
                fixture_paths.append(path)

            def invoke(args, *, env):
                self.assertEqual(args[0], "/fixture/tix")
                self.assertEqual(env.get("TIXOLOGY_QA_KEYCHAIN_NONINTERACTIVE"), "1")
                self.assertEqual(Path(env["TIXOLOGY_KEYCHAIN"]), fixture_paths[0])
                self.assertTrue(fixture_paths[0].is_file())
                raise StopFixture

            with patch("subprocess.run", side_effect=prepare), patch(
                "live_agent_turn.command", side_effect=invoke
            ):
                with self.assertRaises(StopFixture), fixture(root, "/fixture/tix", "/fixture/server"):
                    self.fail("the fixture should stop at its first CLI invocation")
            self.assertEqual(len(fixture_paths), 1)
            self.assertFalse(fixture_paths[0].parent.exists())

    def test_keychain_setup_failure_prevents_cli_launch(self):
        with tempfile.TemporaryDirectory() as directory, patch(
            "subprocess.run", side_effect=subprocess.CalledProcessError(1, "fixture setup")
        ), patch("live_agent_turn.command") as invoke:
            with self.assertRaises(subprocess.CalledProcessError), fixture(
                Path(directory), "/fixture/tix", "/fixture/server"
            ):
                self.fail("the fixture should stop before launching the CLI")
            invoke.assert_not_called()


    def test_native_lookup_rejects_a_missing_explicit_handle(self):
        with tempfile.TemporaryDirectory(prefix="tix-keychain-") as directory:
            path = Path(directory).resolve() / "fixture.keychain-db"
            security = SimpleNamespace(
                SecKeychainSetUserInteractionAllowed=Mock(return_value=0),
                SecKeychainOpen=Mock(return_value=0),
                SecKeychainFindGenericPassword=Mock(return_value=-25300),
            )
            core = SimpleNamespace(CFRelease=Mock())
            with patch("macos_keychain.sys.platform", "darwin"), patch(
                "macos_keychain.c.CDLL", side_effect=[security, core]
            ):
                with self.assertRaisesRegex(RuntimeError, "explicit fixture Keychain"):
                    run_native("contains", path, ("service", "account"))
            security.SecKeychainFindGenericPassword.assert_not_called()


if __name__ == "__main__":
    unittest.main()
