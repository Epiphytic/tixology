"""Exercise the managed release registry in disposable Codex homes."""

from concurrent.futures import ThreadPoolExecutor
import json
import os
import subprocess
import signal
import sys
import unittest
from unittest.mock import patch

import test_codex_release_stage as fixture

sys.path.insert(0, str(fixture.ROOT / "integrations/agent-turn/scripts"))
from codex_release_registry import (
    bind, cancel, collect, finish, mark_good, reject, remember_session, reserve, session_receipt,
)

FIRST, SECOND, THIRD = ("a" * 40, "b" * 40, "c" * 40)
SESSION = "9236aaf1-71ca-4f3b-93ed-f9d6e3ed182b"


class ReleaseRegistry(unittest.TestCase):
    write_bundle = fixture.ReleaseStage.write_bundle
    run_stage = fixture.ReleaseStage.run_stage

    def setUp(self):
        fixture.ReleaseStage.setUp(self)
        self.state.rename(self.home / "tixology-releases")
        self.state = self.home / "tixology-releases"
        self.pending = self.state / "pending.json"
        self.scope = {"origin": "https://example.invalid", "project": "sample",
                      "signer": "1" * 64, "workspace": str(self.home)}

    def publish(self, sha, tag):
        self.write_bundle(commit=sha, tag=tag)
        self.run_stage(tag, sha)

    def launch(self, resume=None):
        return reserve(self.home, scope=self.scope, codex_version="0.177.4", resume=resume)

    def test_operator_release_pin_verifies_exact_retained_digest_without_changing_default(self):
        self.publish(FIRST, "v1.2.3")
        old = self.launch()
        mark_good(self.home, old.reference)
        self.publish(SECOND, "v1.3.0")
        pin = FIRST + ":" + old.receipt["manifest_sha256"]
        def pinned(value):
            return reserve(self.home, scope=self.scope, codex_version="0.177.4", pin=value)
        chosen = pinned(pin)
        self.assertEqual(chosen.receipt["commit"], FIRST)
        self.assertEqual(self.launch().receipt["commit"], SECOND)
        for invalid in ("", FIRST, FIRST + ":" + "0" * 64, THIRD + ":" + "0" * 64):
            with self.assertRaisesRegex(ValueError, "pin"):
                pinned(invalid)
        reject(self.home, chosen.reference)
        with self.assertRaisesRegex(ValueError, "rejected"):
            pinned(pin)

    def test_group_writable_umask_keeps_staging_and_runtime_private(self):
        previous = os.umask(0o002)
        try:
            self.publish(FIRST, "v1.2.3")
            self.assertTrue(self.launch().reference)
        finally:
            os.umask(previous)

    def test_parallel_launch_and_refresh_of_canonical_cache(self):
        self.publish(FIRST, "v1.2.3")
        canonical = self.home / "plugins/cache/tixology"
        for path in (canonical.parent.parent, canonical.parent, canonical):
            path.mkdir(mode=0o700)
        refreshed = canonical / "refreshed"
        refreshed.write_text("canonical marketplace refresh")
        with ThreadPoolExecutor(max_workers=4) as pool:
            choices = list(pool.map(lambda _: self.launch(), range(4)))
        self.assertEqual(len({choice.reference for choice in choices}), 4)
        self.assertEqual(len({choice.options for choice in choices}), 1)
        self.assertEqual(choices[0].hook_path,
                         self.state / f"native-cache/{FIRST}/cache/agent-turn/0.27.0/hooks/hooks.json")
        self.assertEqual(refreshed.read_text(), "canonical marketplace refresh")
        self.assertFalse((self.home / "config.toml").exists())
        self.assertIn("plugins.agent-turn@tixology.enabled=false", choices[0].options)
        self.assertEqual(collect(self.home)["removed"], [])

    def test_exact_resume_and_conservative_inspection(self):
        self.publish(FIRST, "v1.2.3")
        first = self.launch()
        remember_session(self.home, first.reference, SESSION)
        self.publish(SECOND, "v1.3.0")
        self.assertEqual(self.launch().receipt["commit"], SECOND)
        saved = session_receipt(self.home, SESSION)
        self.assertEqual(saved, first.receipt)
        with self.assertRaises(ValueError):
            reserve(self.home, scope={**self.scope, "project": "different"},
                    codex_version="0.177.4", resume=saved)
        resumed = self.launch(saved)
        self.assertEqual(resumed.receipt["commit"], FIRST)
        with patch("codex_release_registry.process_start", return_value=None):
            self.assertEqual(collect(self.home)["removed"], [])
        with patch("codex_release_registry.process_start", return_value=""):
            self.assertIn("unknown", str(collect(self.home)).lower())
        finish(self.home, resumed.reference, retained=False)
        finish(self.home, first.reference, retained=False)
        self.assertIsNone(session_receipt(self.home, SESSION))
        self.assertFalse((self.state / f"release-{FIRST}").exists())

    def test_bound_live_process_pins_candidate_until_exit(self):
        self.publish(FIRST, "v1.2.3")
        old = self.launch()
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        try:
            bind(self.home, old.reference, child.pid)
            child.send_signal(signal.SIGSTOP)
            self.publish(SECOND, "v1.3.0")
            self.assertEqual(finish(self.home, old.reference, retained=False)["removed"], [])
        finally:
            child.send_signal(signal.SIGCONT)
            child.terminate()
            child.wait(timeout=5)
        self.assertFalse(collect(self.home)["retained"].get(f"release-{FIRST}"))
        self.assertFalse((self.state / f"release-{FIRST}").exists())
        self.assertEqual(finish(self.home, old.reference, retained=False)["removed"], [])

    def test_current_tracks_verified_activation_and_rollback_without_moving_hooks(self):
        link = self.state / "current"
        self.publish(FIRST, "v1.2.3")
        first = self.launch()
        self.assertFalse(os.path.lexists(link))
        self.assertTrue(first.pending)
        mark_good(self.home, first.reference)
        self.assertFalse(self.launch().pending)
        self.assertEqual(os.readlink(link), f"release-{FIRST}")
        old_hook = first.hook_path.read_bytes()
        self.publish(SECOND, "v1.3.0")
        second = self.launch()
        self.assertTrue(second.pending)
        self.assertEqual(os.readlink(link), f"release-{FIRST}")
        mark_good(self.home, second.reference)
        self.assertEqual(os.readlink(link), f"release-{SECOND}")
        self.assertEqual(first.hook_path.read_bytes(), old_hook)
        reject(self.home, second.reference)
        self.assertEqual(os.readlink(link), f"release-{FIRST}")
        self.assertFalse(self.launch().pending)
        reject(self.home, first.reference)
        self.assertFalse(os.path.lexists(link))

    def test_current_repair_verifies_active_and_preserves_unrelated_files(self):
        import codex_release_registry as registry
        self.publish(FIRST, "v1.2.3")
        first = self.launch()
        mark_good(self.home, first.reference)
        link = self.state / "current"
        link.unlink(missing_ok=True)
        self.assertEqual(registry.repair_current(self.home), str(self.state / f"release-{FIRST}"))
        link.unlink()
        link.write_text("operator")
        with self.assertRaisesRegex(ValueError, "current"):
            registry.repair_current(self.home)
        self.assertEqual(link.read_text(), "operator")
        link.unlink()
        link.symlink_to("../unrelated")
        with self.assertRaisesRegex(ValueError, "current"):
            registry.repair_current(self.home)
        self.assertEqual(os.readlink(link), "../unrelated")
        link.unlink()
        (self.state / f"release-{FIRST}/manifest.json").write_text("{}")
        with self.assertRaises(ValueError):
            registry.repair_current(self.home)
        self.assertFalse(os.path.lexists(link))

    def test_interrupted_current_replace_keeps_selection_and_repairs_on_next_activation(self):
        self.publish(FIRST, "v1.2.3")
        mark_good(self.home, self.launch().reference)
        self.publish(SECOND, "v1.3.0")
        second = self.launch()
        link = self.state / "current"
        replace = os.replace

        def fail_link(src, dst):
            if dst == link:
                raise OSError("interrupted link update")
            replace(src, dst)

        with patch("codex_release_registry.os.replace", side_effect=fail_link):
            self.assertTrue(mark_good(self.home, second.reference))
        self.assertEqual(os.readlink(link), f"release-{FIRST}")
        self.assertFalse(list(self.state.glob(".current-*")))
        self.assertEqual(json.loads((self.state / "registry.json").read_text())["active"], SECOND)
        self.assertTrue(mark_good(self.home, second.reference))
        self.assertEqual(os.readlink(link), f"release-{SECOND}")

    def test_invalid_rollback_clears_rejected_current(self):
        self.publish(FIRST, "v1.2.3")
        mark_good(self.home, self.launch().reference)
        self.publish(SECOND, "v1.3.0")
        second = self.launch()
        mark_good(self.home, second.reference)
        (self.state / f"release-{FIRST}/manifest.json").write_text("{}")
        reject(self.home, second.reference)
        self.assertFalse(os.path.lexists(self.state / "current"))
        with self.assertRaises(ValueError):
            self.launch()

    def test_current_repeated_activation_and_parallel_repair(self):
        import codex_release_registry as registry
        self.publish(FIRST, "v1.2.3")
        first = self.launch()
        mark_good(self.home, first.reference)
        with patch.object(registry, "verify", side_effect=AssertionError("already active")):
            self.assertTrue(mark_good(self.home, first.reference))
        link = self.state / "current"
        link.unlink()
        link.symlink_to(f"release-{SECOND}")
        self.assertEqual(self.launch().receipt["commit"], FIRST)
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(lambda n: registry.repair_current(self.home) if n % 2
                          else mark_good(self.home, first.reference), range(8)))
        self.assertEqual(os.readlink(link), f"release-{FIRST}")
        debris = self.state / (".current-" + "a" * 32)
        debris.symlink_to(f"release-{FIRST}")
        foreign = self.state / (".current-" + "b" * 32)
        foreign.symlink_to("../outside")
        collect(self.home)
        self.assertFalse(os.path.lexists(debris))
        self.assertTrue(foreign.is_symlink())
        self.assertTrue(link.is_dir())

    def test_rejected_release_restores_previous_good(self):
        self.publish(FIRST, "v1.2.3")
        mark_good(self.home, self.launch().reference)
        self.publish(SECOND, "v1.3.0")
        bad = self.launch()
        mark_good(self.home, bad.reference)
        reject(self.home, bad.reference)
        self.assertEqual(self.launch().receipt["commit"], FIRST)
        with self.assertRaises(ValueError):
            self.launch(bad.receipt)
        self.write_bundle(commit=SECOND, tag="v1.3.0")
        with self.assertRaisesRegex(ValueError, "rejected"):
            self.run_stage("v1.3.0", SECOND)
        self.publish(THIRD, "v1.4.0")
        mark_good(self.home, self.launch().reference)
        self.assertTrue((self.state / f"release-{FIRST}").is_dir())

    def test_tampered_manifest_is_denied_before_alias_publication(self):
        self.publish(FIRST, "v1.2.3")
        anchor = self.state / f"release-{FIRST}.json"
        original = anchor.read_bytes()
        manifest = self.state / f"release-{FIRST}/manifest.json"
        manifest.write_text(json.dumps({"format": 1}))
        with self.assertRaises(ValueError):
            self.launch()
        self.assertEqual(anchor.read_bytes(), original)
        self.assertFalse((self.home / "plugins").exists())


    def test_interrupted_activation_before_native_alias_is_retained(self):
        self.publish(FIRST, "v1.2.3")
        script = """
import json, os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import codex_release_registry as release
release.add_cache = lambda *_: os._exit(79)
release.reserve(Path(sys.argv[2]), scope=json.loads(sys.argv[3]), codex_version="0.177.4")
"""
        crashed = subprocess.run([sys.executable, "-B", "-c", script,
                                  str(fixture.ROOT / "integrations/agent-turn/scripts"),
                                  str(self.home), json.dumps(self.scope)], check=False, timeout=5)
        self.assertEqual(crashed.returncode, 79)
        self.publish(SECOND, "v1.3.0")
        report = collect(self.home)
        self.assertIn("unknown launch outcome", report["retained"][f"release-{FIRST}"])
        self.assertTrue((self.state / f"release-{FIRST}").is_dir())
        self.assertEqual(self.launch().receipt["commit"], SECOND)

    def test_cancel_cannot_remove_concurrent_session_or_bound_reference(self):
        self.publish(FIRST, "v1.2.3")
        self.assertTrue(cancel(self.home, self.launch().reference))
        active = self.launch()
        remember_session(self.home, active.reference, SESSION)
        self.assertFalse(cancel(self.home, active.reference))
        self.assertEqual(session_receipt(self.home, SESSION), active.receipt)

    def test_conflicting_alias_and_tampered_runtime_copy_hold(self):
        from pathlib import Path

        self.publish(FIRST, "v1.2.3")
        selection = self.launch()
        alias = self.home / "plugins/cache/tixology-release-aaaaaaaaaaaa"
        target = alias.readlink()
        foreign = self.home / "foreign"
        foreign.mkdir()
        alias.unlink()
        alias.symlink_to(foreign)
        with self.assertRaisesRegex(ValueError, "foreign"):
            self.launch()
        self.assertEqual(alias.resolve(), foreign)
        alias.unlink()
        alias.symlink_to(target)
        Path(selection.hook_path).write_text("changed")
        with self.assertRaisesRegex(ValueError, "digest"):
            self.launch()

    def test_late_success_cannot_replace_newer_pending(self):
        self.publish(FIRST, "v1.2.3")
        old = self.launch()
        self.publish(SECOND, "v1.3.0")
        self.assertFalse(mark_good(self.home, old.reference))
        self.assertTrue(mark_good(self.home, self.launch().reference))

    def test_forged_resume_receipt_and_incompatible_version_are_denied(self):
        self.publish(FIRST, "v1.2.3")
        ref = self.launch()
        with self.assertRaises(ValueError):
            self.launch({**ref.receipt, "manifest_sha256": "9" * 64})
        with self.assertRaises(ValueError):
            reserve(self.home, scope=self.scope, codex_version="0.177.2", resume=ref.receipt)
