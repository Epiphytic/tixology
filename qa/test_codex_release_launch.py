"""Qualify launch selection with disposable homes and a native-probe fixture."""

import importlib
from pathlib import Path
import tempfile
import json
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

SCRIPTS = Path(__file__).resolve().parents[1] / "integrations/agent-turn/scripts"


class CodexReleaseLaunch(unittest.TestCase):
    def setUp(self):
        with patch("sys.path", [str(SCRIPTS), *sys.path]):
            self.launch = importlib.import_module("codex_release_launch")
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name).resolve()
        (self.home / "tixology-releases").mkdir()
        self.scope = {"origin": "https://fixture.invalid", "project": "fixture", "signer": "a" * 64,
                      "workspace": str(self.home)}
        self.env = {"CODEX_HOME": str(self.home)}
        self.session = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        self.reference = "f" * 32
        self.selection = SimpleNamespace(
            reference=self.reference,
            receipt={"reference": self.reference},
            options=("-c", "plugins.agent-turn@alias.enabled=true"),
            plugin_id="agent-turn@alias",
            hook_path=self.home / "candidate/hooks/hooks.json",
        )
        self.registry = Mock()
        self.registry.reserve.return_value = self.selection
        self.registry.session_receipt.return_value = self.selection.receipt
        self.native = Mock(return_value=True)

    def choose(self, args, *, allow_fresh=True, managed_worker=False):
        return self.launch.select_launch(
            ["codex", *args], self.env, self.scope, registry=self.registry,
            version=lambda *_: "0.177.4", review=self.native, allow_fresh=allow_fresh, managed_worker=managed_worker,
        )

    def test_scoped_signer_and_optional_origin_slash(self):
        env = {**self.env, "TIXOLOGY_SESSION_SOCKET": "/fixture.sock", "TIXOLOGY_SESSION_CAPABILITY": "fixture",
               "TIXOLOGY_ORIGIN": self.scope["origin"] + "/", "TIXOLOGY_PROJECT": self.scope["project"]}
        with patch.object(self.launch.subprocess, "run", return_value=SimpleNamespace(
                stdout=self.scope["signer"] + "\n")):
            scope = self.launch.public_scope("tix", env, self.scope["signer"])
            self.assertEqual(scope["origin"], self.scope["origin"])
            with self.assertRaisesRegex(ValueError, "signer"):
                self.launch.public_scope("tix", env, "b" * 64)

    def test_fresh_flags_are_added_once_before_prompt(self):
        selected = self.choose(["exec", "-s", "workspace-write", "--", "one prompt"])
        self.assertEqual(selected.command, ["codex", *self.selection.options, "exec", "-s",
                                            "workspace-write", "--", "one prompt"])
        self.assertEqual(selected.env[self.launch.REFERENCE], self.reference)
        self.registry.reserve.assert_called_once_with(self.home, scope=self.scope,
                                                     codex_version="0.177.4", resume=None, follow=False)
        self.assertEqual(self.native.call_count, 1)
        self.registry.mark_good.assert_not_called()

    def test_exact_resume_uses_recorded_receipt_and_holds_when_untrusted(self):
        selected = self.choose(["resume", self.session])
        self.registry.session_receipt.assert_called_once_with(self.home, self.session)
        self.registry.reserve.assert_called_once_with(
            self.home, scope=self.scope, codex_version="0.177.4", resume=self.selection.receipt, follow=True,
        )
        self.assertIn(self.session, selected.command)
        self.assertEqual(selected.command.count("--no-daemon"), 1)
        self.native.return_value = False
        with self.assertRaisesRegex(ValueError, "trusted"):
            self.choose(["exec", "resume", self.session])
        self.registry.cancel.assert_called_with(self.home, self.reference)

    def test_untrusted_successor_falls_back_to_recorded_release(self):
        self.native.side_effect = [False, True]
        selected = self.choose(["resume", self.session])
        self.assertEqual(selected.env["TIXOLOGY_CODEX_PIN"], "1")
        self.assertFalse(self.registry.reserve.call_args.kwargs.get("follow"))
        self.assertNotIn(self.launch.PREVIOUS, selected.env)

    def test_worker_keeps_selected_hook_pin_without_inheriting_fresh_selector(self):
        self.env["TIXOLOGY_CODEX_RELEASE_PIN"] = "a" * 40 + ":" + "b" * 64
        pending = self.choose(["exec", "test"])
        child = dict(self.env, TIXOLOGY_TURN_BINDING="assigned")
        self.launch.apply_worker_selection(child, pending)
        self.assertNotIn("TIXOLOGY_CODEX_RELEASE_PIN", child)
        self.assertEqual(child["TIXOLOGY_CODEX_PIN"], "1")
        self.assertEqual(child[self.launch.REFERENCE], self.reference)
        self.assertEqual(child["TIXOLOGY_TURN_BINDING"], "assigned")

    def test_explicit_pin_keeps_recorded_selection(self):
        self.env["TIXOLOGY_CODEX_PIN"] = "1"
        self.choose(["resume", self.session])
        self.assertFalse(self.registry.reserve.call_args.kwargs.get("follow"))

    def test_fresh_release_pin_cannot_fall_back_or_override_a_resume(self):
        pin = "a" * 40 + ":" + "b" * 64
        self.env["TIXOLOGY_CODEX_RELEASE_PIN"] = pin
        selected = self.choose(["exec", "test"])
        self.assertEqual(self.registry.reserve.call_args.kwargs["pin"], pin)
        self.assertEqual(selected.env["TIXOLOGY_CODEX_PIN"], "1")
        self.assertNotIn("TIXOLOGY_CODEX_RELEASE_PIN", selected.env)
        self.native.return_value = False
        with self.assertRaisesRegex(ValueError, "trusted"):
            self.choose(["exec", "test"])
        self.registry.cancel.assert_called_once()
        for args in (["resume", self.session], ["app-server"]):
            with self.assertRaisesRegex(ValueError, "pin"):
                self.choose(args)
        with self.assertRaisesRegex(ValueError, "pin"):
            self.choose(["exec", "test"], allow_fresh=False)
        self.registry.reserve.return_value = None
        with self.assertRaisesRegex(ValueError, "pin"):
            self.choose(["exec", "test"])

    def test_release_pin_never_silently_runs_a_wrapper_or_unmanaged_home(self):
        self.env["TIXOLOGY_CODEX_RELEASE_PIN"] = "a" * 40 + ":" + "b" * 64
        with self.assertRaisesRegex(ValueError, "pin"):
            self.launch.select_launch(["custom-codex", "exec", "test"], self.env, self.scope)
        (self.home / "tixology-releases").rmdir()
        with self.assertRaisesRegex(ValueError, "pin"):
            self.choose(["exec", "test"])
        self.registry.reserve.assert_not_called()

    def test_pending_trust_keeps_original_invocation(self):
        self.native.return_value = False
        selected = self.choose(["exec", "one prompt"])
        self.assertEqual(selected.command, ["codex", "exec", "one prompt"])
        self.assertNotIn(self.launch.REFERENCE, selected.env)
        self.registry.cancel.assert_called_once_with(self.home, self.reference)
        self.registry.reject.assert_not_called()

    def test_git_marketplace_is_guarded_before_first_release_is_staged(self):
        (self.home / "tixology-releases").rmdir()
        (self.home / "plugins/cache/tixology/agent-turn/0.29.0").mkdir(parents=True)
        checkout = self.home / ".tmp/marketplaces/tixology"
        manifest = checkout / ".agents/plugins/marketplace.json"
        manifest.parent.mkdir(parents=True)
        manifest.write_text('{"name":"tixology"}')
        config = self.home / "config.toml"
        original = ('[marketplaces.tixology]\nsource_type = "git"\n'
                    'source = "https://github.com/Epiphytic/tixology.git"\n')
        config.write_text(original)
        override = ("-c", 'marketplaces.tixology.source_type="local"',
                    "-c", "marketplaces.tixology.source=" + json.dumps(str(checkout)))
        self.assertEqual(self.choose(["exec", "test"]).command, ["codex", *override, "exec", "test"])
        self.assertEqual(self.choose(["test"]).command, ["codex", *override, "--no-daemon", "test"])
        self.assertEqual(config.read_text(), original)
        self.registry.reserve.assert_not_called()

    def test_managed_inline_options_validate_each_value(self):
        for flag in ("--config", "-c"):
            with self.subTest(flag=flag):
                args = ["exec", flag + '=default_permissions="builder"', "--enable=network_proxy"]
                self.assertIsNotNone(self.choose(args + ["test"], managed_worker=True).selection)
                unsafe = ["exec", "-c", 'default_permissions="builder"',
                          flag + '=marketplaces.tixology.source="/other"', "test"]
                self.assertIsNone(self.choose(unsafe, managed_worker=True).selection)

    def test_managed_builder_profile_selects_reviewed_release_without_config_override(self):
        args = ["exec", "-m", "gpt-6.2-sol", "--enable", "network_proxy",
                "-c", 'default_permissions="builder"',
                "-c", 'permissions.builder.extends=":workspace"',
                "-c", 'permissions.builder.filesystem={ "/tmp/fixture.lock" = "write" }',
                "-c", 'permissions.builder.network.enabled=true',
                "-c", 'shell_environment_policy.include_only=["PATH"]', "test"]
        self.assertIsNone(self.choose(args).selection)
        for extra in (["-c", 'plugins.agent-turn@tixology.enabled=false'],
                      ["--enable", "plugins"], ["-c", 'marketplaces.tixology.ref="operator"']):
            self.assertIsNone(self.choose(args[:-1] + extra + ["test"], managed_worker=True).selection)
        self.registry.reserve.assert_not_called()
        selected = self.choose(args, managed_worker=True)
        self.assertEqual(selected.command, ["codex", *self.selection.options, *args])
        self.native.assert_called_once()

    def test_unsupported_and_retained_context_do_not_reserve(self):
        for args, allowed in ((["--profile", "operator"], True),
                              (["app-server"], True),
                              (["exec", "follow-up"], False)):
            with self.subTest(args=args):
                self.assertEqual(self.choose(args, allow_fresh=allowed).command, ["codex", *args])
        self.registry.reserve.assert_not_called()
        with self.assertRaisesRegex(ValueError, "exact"):
            self.choose(["resume", "--last"])

    def test_old_exact_resume_never_selects_pending(self):
        self.registry.session_receipt.return_value = None
        command = ["codex", "resume", self.session]
        self.assertEqual(self.choose(command[1:]).command, command)
        self.registry.reserve.assert_not_called()

    def test_operator_pin_and_racing_pin_preserve_the_original_marketplace(self):
        config = self.home / "config.toml"
        config.write_text('[marketplaces.tixology]\nref = "operator"\n')
        self.assertEqual(self.choose(["exec", "one prompt"]).command, ["codex", "exec", "one prompt"])
        self.registry.reserve.assert_not_called()
        # A pin cannot redirect an exact, already recorded resume.
        self.assertIn(self.session, self.choose(["resume", self.session]).command)
        config.unlink()

        def adds_pin(*_, **__):
            config.write_text('[marketplaces.tixology]\nref = "new pin"\n')
            return True

        self.native.side_effect = adds_pin
        with self.assertRaisesRegex(ValueError, "changed"):
            self.choose(["exec", "one prompt"])
        self.registry.cancel.assert_called_once_with(self.home, self.reference)

    def test_native_review_does_not_open_a_thread_or_change_trust(self):
        self.selection.hook_path.parent.mkdir(parents=True)
        self.selection.hook_path.write_text('{"hooks":{"Stop":[{"hooks":[{}]}]}}')
        native = self.home / "codex"
        native.write_text("#!" + sys.executable + "\n" + r"""
import json, os, sys
assert "app-server" in sys.argv
for line in sys.stdin:
    event = json.loads(line)
    method = event["method"]
    assert method in {"initialize", "initialized", "hooks/list"}, method
    if method == "initialized":
        continue
    result = {}
    if method == "hooks/list":
        cwd, = event["params"]["cwds"]
        result = {"data": [{"cwd": cwd, "errors": [], "hooks": [{
            "eventName": "Stop", "pluginId": "agent-turn@alias", "source": "plugin",
            "enabled": True, "trustStatus": os.environ["TRUST"],
            "sourcePath": os.environ["MANIFEST"],
        }]}]}
    print(json.dumps({"id": event["id"], "result": result}), flush=True)
""")
        native.chmod(0o700)
        env = {**self.env, "MANIFEST": str(self.selection.hook_path)}
        self.assertTrue(self.launch.review_native([str(native)], {**env, "TRUST": "trusted"},
                                                  self.scope, self.selection))
        self.assertFalse(self.launch.review_native([str(native)], {**env, "TRUST": "modified"},
                                                   self.scope, self.selection))
        with self.assertRaises(self.launch.PendingHookReview):
            self.launch.review_native([str(native)], {**env, "TRUST": "untrusted"},
                                      self.scope, self.selection, pending_review=True)
        self.assertFalse(self.launch.review_native([str(native)], {**env, "TRUST": "modified"},
                                                   self.scope, self.selection, pending_review=True))

    def test_pool_waits_only_for_a_pending_candidate(self):
        def probe(*_, pending_review=False, **__):
            if pending_review:
                raise self.launch.PendingHookReview("fixture alias")
            return False

        for staged in (True, False):
            self.selection.pending = staged
            with self.subTest(staged=staged):
                error = self.launch.PendingHookReview if staged else ValueError
                with self.assertRaises(error) as caught:
                    self.launch.select_launch(
                        ["codex", "exec", "test"], self.env, self.scope,
                        registry=self.registry, version=lambda *_: "0.177.4", review=probe,
                        pool_admission=True,
                    )
                self.assertIs(type(caught.exception), error)
                self.registry.cancel.assert_called_with(self.home, self.reference)

    def test_startup_record_is_bound_to_the_reference_and_exact_session(self):
        env = {**self.env, self.launch.REFERENCE: self.reference,
               self.launch.HOOK_SOURCE: str(self.selection.hook_path),
               self.launch.WORKSPACE: str(self.home)}
        event = {"hook_event_name": "SessionStart", "source": "startup",
                 "session_id": self.session, "cwd": str(self.home)}
        self.launch.note_startup(event, env, registry=self.registry, source=self.selection.hook_path)
        self.registry.remember_session.assert_called_once_with(self.home, self.reference, self.session)
        self.registry.mark_good.assert_called_once_with(self.home, self.reference)
        with self.assertRaisesRegex(ValueError, "different plugin"):
            self.launch.note_startup(event, env, registry=self.registry, source=self.home / "other.json")
        self.launch.note_startup({**event, "source": "compact"}, env, registry=self.registry,
                                 source=self.selection.hook_path)
        self.assertEqual(self.registry.remember_session.call_count, 1)


if __name__ == "__main__":
    unittest.main()
