"""Exercise two local releases in the same Codex home without network access."""

import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

import test_codex_release_registry as registry
from test_codex_release_stage import FILES, ROOT


class LiveUpdates(unittest.TestCase):
    setUp = registry.ReleaseRegistry.setUp
    publish = registry.ReleaseRegistry.publish
    write_bundle = registry.ReleaseRegistry.write_bundle
    run_stage = registry.ReleaseRegistry.run_stage
    launch = registry.ReleaseRegistry.launch

    def test_local_selection_and_stable_retention(self):
        import test_codex_release_stage as fixture
        self.publish(registry.FIRST, "v1.2.3")
        self.write_bundle(commit=registry.SECOND, tag="v0.0.0")
        local = fixture.stage.stage(self.state, self.bundle, "v0.0.0", registry.SECOND, "0.177.4", local=True)
        self.assertNotEqual(local["commit"], registry.SECOND)
        selection = self.launch()
        self.assertEqual(selection.receipt["commit"], local["commit"])
        self.assertEqual(registry.collect(self.home)["removed"], [])
        registry.reject(self.home, selection.reference)
        self.assertEqual(self.launch().receipt["commit"], registry.FIRST)
        with self.assertRaisesRegex(ValueError, "rejected"):
            fixture.stage.stage(self.state, self.bundle, "v0.0.0", registry.SECOND, "0.177.4", local=True)
        self.publish(registry.SECOND, "v1.3.0")
        self.assertEqual(self.launch().receipt["commit"], registry.SECOND)

    def test_follow_and_pin(self):
        self.publish(registry.FIRST, "v1.2.3")
        old = self.launch()
        registry.remember_session(self.home, old.reference, registry.SESSION)
        self.publish(registry.SECOND, "v1.3.0")
        latest = registry.reserve(self.home, scope=self.scope, codex_version="0.177.4",
                                  resume=old.receipt, follow=True)
        self.assertEqual(latest.receipt["commit"], registry.SECOND)
        self.assertEqual(self.launch(old.receipt).receipt["commit"], registry.FIRST)
        with self.assertRaises(ValueError):
            registry.reserve(self.home, scope={**self.scope, "project": "other"},
                             codex_version="0.177.4", resume=old.receipt, follow=True)
        registry.remember_session(self.home, latest.reference, registry.SESSION, previous=old.reference)
        self.assertEqual(registry.session_receipt(self.home, registry.SESSION), latest.receipt)
        with self.assertRaises(ValueError):
            registry.remember_session(self.home, old.reference, registry.SESSION, previous=old.reference)

    def test_existing_hook_follows_verified_matching_manifest(self):
        plugin = ROOT / "integrations/agent-turn"
        cache = self.home / "plugins/cache/tixology/agent-turn/0.29.0"
        (cache / "scripts").mkdir(parents=True)
        (cache / "hooks").mkdir()
        manifest = (plugin / "hooks/hooks.json").read_bytes()
        (cache / "hooks/hooks.json").write_bytes(manifest)
        for name in ["trace-hook.py", "codex_release_registry.py", "codex_release_launch.py", "live_release.py"]:
            (cache / "scripts" / name).write_bytes((plugin / "scripts" / name).read_bytes())
        script = cache / "scripts/trace-hook.py"
        script.write_text(script.read_text().split("from contextlib")[0] + 'print("old")\n')
        def run(**env):
            return subprocess.check_output([sys.executable, "-B", script], text=True,
                                           env={"CODEX_HOME": str(self.home), "TIXOLOGY_CODEX_HOST_VERSION": "0.177.4", **env}).strip()
        self.assertEqual(run(), "old")
        with patch.dict(FILES, {"hooks/hooks.json": manifest, "scripts/trace-hook.py": b'print("new")\n'}):
            self.publish(registry.SECOND, "v1.3.0")
        self.assertEqual(run(), "new")
        self.assertEqual(run(TIXOLOGY_CODEX_HOST_VERSION="0.150.0"), "old")
        self.assertEqual(run(TIXOLOGY_CODEX_PIN="1"), "old")
        (self.home / "config.toml").write_text('[marketplaces.tixology]\nref="custom"\n')
        self.assertEqual(run(), "old")
        (self.home / "config.toml").unlink()
        (cache / "hooks/hooks.json").write_text("{}")
        self.assertEqual(run(), "old")
        (cache / "hooks/hooks.json").write_bytes(manifest)
        candidate = self.state / ("release-" + registry.SECOND)
        (candidate / "integrations/agent-turn/scripts/trace-hook.py").write_text('print("tampered")')
        self.assertEqual(run(), "old")
