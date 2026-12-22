"""Offline checks for the enrolled-host stable release command."""

import json
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import post_release_codex_adoption as adoption


COMMIT = "a" * 40
TAG = "v1.2.3"
SESSION = "b" * 8 + "-bbbb-bbbb-bbbb-" + "b" * 12
PREDECESSOR = "c" * 40
SCOPE = {"origin": "https://fixture.invalid", "project": "fixture", "signer": "d" * 64}


class AdoptionTest(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.repo = Path(temporary.name).resolve()
        self.home = self.repo / "codex"
        self.state = self.home / "tixology-releases"
        self.home.mkdir(mode=0o700)
        self.state.mkdir(mode=0o700)
        self.install_dir = self.repo / "bin"
        self.env = {"CODEX_HOME": str(self.home), "TIX_INSTALL_DIR": str(self.install_dir)}
        self.scope = {**SCOPE, "workspace": str(self.repo)}
        self.package = self.repo / "integrations/agent-turn"
        self.package.mkdir(parents=True)
        (self.package / "plugin.json").write_text('{"version":"0.28.0"}')
        self.pending = {"tag": TAG, "commit": COMMIT, "plugin_version": "0.28.0",
                        "format": 1, "status": "pending", "candidate": f"release-{COMMIT}",
                        "marketplace": f"tixology-release-{COMMIT[:12]}", "bundle_sha256": "e" * 64}
        self.run = {"path": ".github/workflows/release.yml", "event": "push", "head_branch": "main",
                    "status": "completed", "conclusion": "success", "head_sha": COMMIT,
                    "repository": {"full_name": "Epiphytic/tixology"},
                    "head_repository": {"full_name": "Epiphytic/tixology"}}
        self.predecessor = self.home / "plugins/cache/tixology/agent-turn/0.27.0/plugin.json"
        self.predecessor.parent.mkdir(parents=True)
        self.predecessor.write_text(PREDECESSOR)
        self.native_config = self.home / "config.toml"
        self.native_config.write_text('[plugins."agent-turn@tixology"]\nenabled = true\n')
        self.original_config = self.native_config.read_bytes()
        state = adoption.registry.registry(self.state)
        state["active"] = PREDECESSOR
        adoption.registry.write_registry(self.state, state)
        self.calls = []
        self.peeled = COMMIT
        self.held = False
        self.codex_version = "0.177.4"
        self.publish = {"jobs": [{"name": "publish", "conclusion": "success",
                                 "steps": [{"name": "Publish attested release assets", "conclusion": "success"}]}]}
        self.version = "tix 1.2.3"
        self.patches = [
            patch.object(adoption, "command", side_effect=self.command),
            patch.object(adoption.launcher, "public_scope", return_value=self.scope),
            patch.object(adoption.launcher, "marketplace_guard", return_value=((), False)),
            patch.object(adoption.launcher, "running_version", side_effect=lambda *_: self.codex_version),
            patch.object(adoption.registry, "verify"),
            patch.object(adoption, "fresh_session", side_effect=self.fresh_session),
        ]
        for item in self.patches:
            item.start()
            self.addCleanup(item.stop)

    def command(self, argv, env, cwd, **kwargs):
        args = [str(arg) for arg in argv]
        self.calls.append(args)
        if args[:2] == ["gh", "api"]:
            if args[-1].endswith("/releases/latest"):
                return json.dumps({"tag_name": TAG, "draft": False, "prerelease": False})
            if "/jobs?" in args[-1]:
                return json.dumps(self.publish)
            if "/git/ref/tags/" in args[-1]:
                return json.dumps({"object": {"type": "commit", "sha": self.peeled}})
            return json.dumps(self.run)
        if args[:2] == ["git", "rev-parse"]:
            return COMMIT
        if args[:2] == ["git", "status"]:
            return ""
        if args[0] == "bash":
            self.assertEqual(env.get("TIX_LOCAL_DEVELOPER_ID_SHA1"), self.env.get("TIX_LOCAL_DEVELOPER_ID_SHA1"))
            self.assertEqual(env["TIX_EXPECTED_RELEASE_TAG"], TAG)
            self.assertEqual(env["TIX_EXPECTED_RELEASE_COMMIT"], COMMIT)
            if not self.held:
                anchor = {**self.pending, "manifest_sha256": "f" * 64, "marketplace_sha256": "a" * 64}
                for path, value in (("pending.json", self.pending), (f"release-{COMMIT}.json", anchor)):
                    record = self.state / path
                    record.write_text(json.dumps(value))
                    record.chmod(0o600)
            return ""
        if args[-1] == "--version":
            return self.version
        self.fail(f"Unexpected command: {args}")

    def fresh_session(self, home, cwd, env, scope, commit, plugin_version):
        self.assertEqual((home, scope, commit, plugin_version), (self.home, self.scope, COMMIT, "0.28.0"))
        self.assertEqual(env["TIXOLOGY_TURN_BINARY"], str(self.install_dir / "tix"))
        state = adoption.registry.registry(self.state)
        if state["active"] != COMMIT:
            state["previous"], state["active"] = state["active"], COMMIT
        adoption.registry.write_registry(self.state, state)
        return {"session": SESSION, "manifest_sha256": "f" * 64, "skills": ["agent-turn:record-findings"],
                "hooks": ["postToolUse", "sessionStart", "stop"], "tool": "commandExecution"}

    def adopt(self):
        return adoption.adopt(self.repo, self.env, 42)

    def test_success_and_repeat_have_one_installation_and_fresh_session(self):
        receipt = self.adopt()
        self.assertEqual((receipt["tag"], receipt["commit"], receipt["plugin_version"], receipt["session"]),
                         (TAG, COMMIT, "0.28.0", SESSION))
        self.assertEqual(self.adopt(), receipt)
        self.assertEqual(adoption.fresh_session.call_count, 1)
        self.assertEqual(sum(args[0] == "bash" for args in self.calls), 1)
        record = self.state / f"adoption-{COMMIT}.json"
        self.assertEqual(json.loads(record.read_bytes()), receipt)
        self.assertEqual(record.stat().st_mode & 0o777, 0o600)

    @patch.object(adoption.sys, "platform", "darwin")
    def test_setup_requires_signing_choice_for_signed_installation(self):
        self.install_dir.mkdir()
        binary = self.install_dir / "tix"
        binary.write_bytes(b"signed")
        self.held = True
        with patch.object(adoption.subprocess, "run") as probe:
            probe.return_value.returncode = 0
            probe.return_value.stderr = "Authority=Developer ID Application: Fixture\n"
            with self.assertRaisesRegex(ValueError, "TIX_LOCAL_DEVELOPER_ID_SHA1"):
                self.adopt()
            self.assertFalse(any(args[0] == "bash" for args in self.calls))
            self.assertEqual(binary.read_bytes(), b"signed")
            self.assertIn(str(binary), probe.call_args.args[0])
            self.env["TIX_LOCAL_DEVELOPER_ID_SHA1"] = "a" * 40
            with self.assertRaisesRegex(ValueError, "staging held"):
                self.adopt()
            self.assertEqual(sum(args[0] == "bash" for args in self.calls), 1)
            probe.assert_called_once()

    @patch.object(adoption.sys, "platform", "darwin")
    def test_adhoc_installation_and_staged_repeat(self):
        self.install_dir.mkdir()
        (self.install_dir / "tix").touch()
        with patch.object(adoption.subprocess, "run") as probe:
            probe.return_value.returncode = 0
            probe.return_value.stderr = "Signature=adhoc\n"
            receipt = self.adopt()
            probe.assert_called_once()
            probe.reset_mock()
            self.assertEqual(self.adopt(), receipt)
            probe.assert_not_called()

    @patch.object(adoption.sys, "platform", "darwin")
    def test_unknown_signature_and_invalid_identity_stop_before_setup(self):
        self.install_dir.mkdir()
        (self.install_dir / "tix").touch()
        with patch.object(adoption.subprocess, "run") as probe:
            probe.return_value.returncode = 1
            probe.return_value.stderr = "cannot inspect"
            with self.assertRaisesRegex(ValueError, "signature"):
                self.adopt()
            self.env["TIX_LOCAL_DEVELOPER_ID_SHA1"] = "invalid"
            with self.assertRaisesRegex(ValueError, "fingerprint"):
                self.adopt()
            self.assertFalse(any(args[0] == "bash" for args in self.calls))

    @patch.object(adoption.sys, "platform", "darwin")
    def test_signature_probe_failure_holds_existing_cli(self):
        self.install_dir.mkdir()
        (self.install_dir / "tix").touch()
        for failure in (OSError("unavailable"), subprocess.TimeoutExpired("codesign", 20)):
            with self.subTest(failure=failure), patch.object(adoption.subprocess, "run", side_effect=failure):
                with self.assertRaisesRegex(ValueError, "inspect.*signature"):
                    self.adopt()
        self.assertFalse(any(args[0] == "bash" for args in self.calls))

    def test_signature_probe_only_for_existing_macos_binary(self):
        with patch.object(adoption.subprocess, "run") as probe:
            binary = self.install_dir / "tix"
            with patch.object(adoption.sys, "platform", "darwin"):
                adoption.check_install_signature(binary, self.env)
            self.install_dir.mkdir()
            binary.touch()
            with patch.object(adoption.sys, "platform", "linux"):
                adoption.check_install_signature(binary, self.env)
            probe.assert_not_called()

    def test_unpublished_run_has_no_installation(self):
        self.run["conclusion"] = "failure"
        with self.assertRaisesRegex(ValueError, "successful"):
            self.adopt()
        self.assertFalse(any(args[0] == "bash" for args in self.calls))
        adoption.fresh_session.assert_not_called()

    def test_native_version_change_rechecks_fresh_session(self):
        self.adopt()
        self.codex_version = "0.177.5"
        self.adopt()
        self.assertEqual(adoption.fresh_session.call_count, 2)

    def test_skipped_publication_has_no_installation(self):
        self.publish["jobs"][0]["conclusion"] = "skipped"
        with self.assertRaisesRegex(ValueError, "publication"):
            self.adopt()
        self.assertFalse(any(args[0] == "bash" for args in self.calls))

    def test_latest_tag_on_another_commit_has_no_installation(self):
        self.peeled = PREDECESSOR
        with self.assertRaisesRegex(ValueError, "does not match"):
            self.adopt()
        self.assertFalse(any(args[0] == "bash" for args in self.calls))

    def test_setup_hold_writes_no_adoption_receipt(self):
        self.held = True
        with self.assertRaisesRegex(ValueError, "staging held"):
            self.adopt()
        adoption.fresh_session.assert_not_called()
        self.assertEqual(adoption.registry.registry(self.state)["active"], PREDECESSOR)
        self.assertFalse(list(self.state.glob("adoption-*.json")))

    def test_operator_pin_preserves_predecessor(self):
        adoption.launcher.marketplace_guard.return_value = ((), True)
        before = self.predecessor.stat()
        with self.assertRaisesRegex(ValueError, "operator.*pin"):
            self.adopt()
        adoption.fresh_session.assert_not_called()
        self.assertEqual(self.predecessor.stat().st_ino, before.st_ino)
        self.assertEqual(self.predecessor.read_text(), PREDECESSOR)
        self.assertEqual(self.native_config.read_bytes(), self.original_config)
        self.assertFalse(list(self.state.glob("adoption-*.json")))

    def test_trust_hold_keeps_predecessor_and_can_be_retried(self):
        before = self.predecessor.stat()
        adoption.fresh_session.side_effect = ValueError("native trust review required")
        with self.assertRaisesRegex(ValueError, "native trust"):
            self.adopt()
        self.assertFalse(list(self.state.glob("adoption-*.json")))
        self.assertEqual(self.predecessor.stat().st_ino, before.st_ino)
        self.assertEqual(self.predecessor.read_text(), PREDECESSOR)
        self.assertEqual(adoption.registry.registry(self.state)["active"], PREDECESSOR)
        adoption.fresh_session.side_effect = self.fresh_session
        self.assertEqual(self.adopt()["session"], SESSION)
        self.assertEqual(self.predecessor.stat().st_ino, before.st_ino)
        self.assertEqual(self.predecessor.read_text(), PREDECESSOR)
        self.assertEqual(self.native_config.read_bytes(), self.original_config)
        self.assertEqual(adoption.registry.registry(self.state)["previous"], PREDECESSOR)
        self.assertEqual(sum(args[0] == "bash" for args in self.calls), 1)

    def test_guided_review_keeps_native_approval_and_resumes(self):
        selection = adoption.registry.LaunchSelection(
            {"commit": COMMIT, "manifest_sha256": "f" * 64},
            ("-c", "plugins.agent-turn@tixology.enabled=false"), "agent-turn@" + self.pending["marketplace"],
            self.package / "hooks.json", "reference")
        selection.hook_path.write_text('{"hooks":{"Stop":[{"hooks":[{"command":"true"}]}]}}')
        hook = {"eventName": "stop", "source": "plugin", "pluginId": selection.plugin_id,
                "enabled": True, "sourcePath": str(selection.hook_path), "trustStatus": "untrusted"}
        entry = {"cwd": str(self.repo), "errors": [], "hooks": [hook]}
        self.env["TIXOLOGY_SESSION_CAPABILITY"] = "never-forward"
        with patch.object(adoption.registry, "reserve", return_value=selection), \
                patch.object(adoption.registry, "cancel") as cancel, \
                patch.object(adoption.launcher, "native_rpc") as rpc, \
                patch.object(adoption.subprocess, "run") as run, \
                patch.object(adoption.sys.stdin, "isatty", return_value=True), \
                patch.object(adoption.sys.stderr, "isatty", return_value=False) as tty:
            rpc.return_value.__enter__.return_value.return_value = {"data": [entry]}
            def review():
                return adoption.adopt(self.repo, self.env, 42, review=True)
            hook["sourcePath"] = str(self.predecessor)
            with self.assertRaisesRegex(ValueError, "inventory"):
                review()
            run.assert_not_called()
            hook["sourcePath"] = str(selection.hook_path)
            with self.assertRaisesRegex(ValueError, "interactive terminal"):
                review()
            run.assert_not_called()
            tty.return_value = True
            with self.assertRaisesRegex(ValueError, "trust"):
                review()
            adoption.fresh_session.assert_not_called()
            self.assertEqual(adoption.registry.registry(self.state)["active"], PREDECESSOR)
            self.assertEqual(cancel.call_count, 3)
            self.assertNotIn("TIXOLOGY_SESSION_CAPABILITY", run.call_args.kwargs["env"])
            self.assertIn("--no-daemon", run.call_args.args[0])
            self.assertIn(selection.options[1], run.call_args.args[0])
            run.side_effect = lambda *a, **kw: hook.update(trustStatus="trusted")
            self.assertEqual(review()["session"], SESSION)
            self.assertEqual(self.native_config.read_bytes(), self.original_config)
            self.assertEqual(sum(args[0] == "bash" for args in self.calls), 1)

    def test_rejected_release_identified_without_native_launch(self):
        state = adoption.registry.registry(self.state)
        state["rejected"] = [COMMIT]
        adoption.registry.write_registry(self.state, state)
        with self.assertRaisesRegex(ValueError, "rejected"):
            self.adopt()
        adoption.fresh_session.assert_not_called()

    def test_version_mismatch_leaves_no_receipt(self):
        self.version = "tix 1.2.2"
        with self.assertRaisesRegex(ValueError, "version mismatch"):
            self.adopt()
        adoption.fresh_session.assert_not_called()
        self.assertFalse(list(self.state.glob("adoption-*.json")))


if __name__ == "__main__":
    unittest.main()
