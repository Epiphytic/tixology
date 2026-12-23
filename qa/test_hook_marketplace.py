"""Isolated tests for the native marketplace used by live hook entry points."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import unittest
from unittest.mock import patch

import test_codex_release_registry as fixture
from test_codex_release_stage import FILES, ROOT
import test_codex_release_installer as installer
import codex_release_launch as launch


class HookMarketplace(unittest.TestCase):
    setUp = fixture.ReleaseRegistry.setUp
    publish = fixture.ReleaseRegistry.publish
    write_bundle = fixture.ReleaseRegistry.write_bundle
    run_stage = fixture.ReleaseRegistry.run_stage

    def prepare(self):
        import codex_hook_marketplace as tool
        self.tool = tool
        self.config = self.home / "config.toml"
        self.source = {"source_type": "git", "source": tool.UPSTREAM}
        self.configure(self.source)
        self.publish(fixture.FIRST, "v1.2.2")
        self.package = self.home / "plugins/cache/tixology/agent-turn/0.27.0"
        self.package.parent.mkdir(parents=True, mode=0o700)
        shutil.copytree(self.state / ("release-" + fixture.FIRST) / "integrations/agent-turn", self.package)

    def configure(self, source):
        self.config.write_text('[plugins."agent-turn@tixology"]\nenabled=true\n[marketplaces.tixology]\n' +
                               "".join(f"{key}={json.dumps(value)}\n" for key, value in source.items()))
        self.config.chmod(0o600)

    def test_anchor_survives_collection_and_follows_verified_compatible_hooks(self):
        plugin = ROOT / "integrations/agent-turn"
        scripts = {f"scripts/{name}.py": (plugin / f"scripts/{name}.py").read_bytes()
                   for name in ("live_release", "codex_release_launch", "codex_release_registry",
                                "codex_hook_marketplace")}
        script = "scripts/example.py"
        scripts[script] = b'from live_release import dispatch\ndispatch(__file__)\nprint("old")\n'
        with patch.dict(FILES, scripts):
            self.prepare()
        source = self.tool.prepare(self.home, "0.177.4")
        self.configure(source)
        with patch.dict(FILES, {script: b'print("new")\n'}):
            self.publish(fixture.SECOND, "v1.3.0")
        fixture.collect(self.home)
        self.assertFalse((self.state / ("release-" + fixture.FIRST)).exists())
        self.assertEqual(launch.marketplace_guard(self.home), ((), False))

        def run(**settings):
            env = {"CODEX_HOME": str(self.home), "TIXOLOGY_CODEX_HOST_VERSION": "0.177.4", **settings}
            return subprocess.check_output([sys.executable, "-B", self.package / script],
                                           env=env, text=True).strip()

        self.assertEqual(run(), "new")
        self.assertEqual(run(TIXOLOGY_CODEX_PIN="1"), "old")
        self.configure(dict(source, ref="custom"))
        self.assertEqual(run(), "old")
        self.configure(source)
        (Path(source["source"]) / "integrations/agent-turn/scripts/start").write_bytes(b"changed")
        self.assertEqual(run(), "old")

    def test_refuse_unverified_cache_and_unrelated_source(self):
        self.prepare()
        self.configure({"source_type": "local", "source": str(self.home)})
        self.assertEqual(launch.marketplace_guard(self.home), ((), True))
        with self.assertRaisesRegex(ValueError, "custom marketplace"):
            self.tool.configure(self.home, {}, enable=True)
        self.configure(dict(self.source, ref="v1.2.2"))
        with self.assertRaisesRegex(ValueError, "operator pin"):
            self.tool.configure(self.home, {}, enable=True)
        self.configure(self.source)
        (self.package / "plugin.json").write_bytes(b"tampered")
        with self.assertRaises(ValueError):
            self.tool.prepare(self.home, "0.177.4")

    def test_conflicting_layer_blocks_enrollment(self):
        self.prepare()
        layers = [{"name": {"type": "user", "file": str(self.config)}, "version": "version"}]
        self.assertEqual(self.tool.user_version(layers, self.config), "version")
        layers.append({"name": {"type": "project"}, "config": {"marketplaces": {"tixology": self.source}}})
        with self.assertRaisesRegex(ValueError, "another configuration layer"):
            self.tool.user_version(layers, self.config)

    def test_installer_stages_only_for_recognized_anchor(self):
        with patch.dict(FILES, {"scripts/codex_hook_marketplace.py": b"# example"}):
            self.prepare()
        source = self.tool.prepare(self.home, "0.177.4")
        self.configure(source)
        setup = installer.InstallerStage()
        setup.setUp()
        self.addCleanup(setup.doCleanups)
        setup.env["CODEX_HOME"] = str(self.home)
        self.assertIn("Pending review", setup.install())
        self.configure(dict(source, ref="manual"))
        self.assertIn("pin or customized", setup.install())

    def test_protection_retry_keeps_verified_selection(self):
        with patch.dict(FILES, {"scripts/codex_hook_marketplace.py": b"# example"}):
            self.prepare()
        self.configure(self.tool.prepare(self.home, "0.177.4"))
        before = self.config.read_bytes()
        with patch.object(self.tool, "native_rpc", side_effect=AssertionError):
            self.tool.configure(self.home, {}, enable=True)
        self.assertEqual(self.config.read_bytes(), before)

    def test_private_native_cache_preserves_signed_content_and_execution(self):
        with patch.dict(FILES, {"scripts/codex_hook_marketplace.py": b"# example"}):
            self.prepare()
        modes = {"scripts/start": 0o700, "hooks/hooks.json": 0o600}
        for name, mode in modes.items():
            (self.package / name).chmod(mode)
        before = self.config.read_bytes()
        self.tool.prepare(self.home, "0.177.4")
        self.assertEqual(before, self.config.read_bytes())
        for name, mode in modes.items():
            path = self.package / name
            self.assertEqual(path.stat().st_mode & 0o777, mode)
            for unsafe in (mode ^ 0o100, mode | 0o020, mode | 0o4000):
                path.chmod(unsafe)
                with self.assertRaises(ValueError):
                    self.tool.prepare(self.home, "0.177.4")
            path.chmod(mode)
        staged = self.state / ("release-" + fixture.FIRST) / "integrations/agent-turn/scripts/start"
        staged.chmod(0o700)
        with self.assertRaises(ValueError):
            self.tool.prepare(self.home, "0.177.4")

    def test_setup_protection_refuses_a_pin_before_launch(self):
        self.prepare()
        self.configure(dict(self.source, ref="pinned"))
        before = self.config.read_bytes()
        result = subprocess.run(
            ["bash", str(ROOT / "setup.sh"), "--protect-codex-hooks"], cwd=self.home,
            env={"HOME": str(self.home), "CODEX_HOME": str(self.home),
                 "PATH": str(Path(sys.executable).parent) + ":/usr/bin:/bin"},
            text=True, capture_output=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("operator pin", result.stderr)
        self.assertEqual(self.config.read_bytes(), before)
