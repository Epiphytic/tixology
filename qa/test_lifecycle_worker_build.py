"""Verify that cold compilation finishes before the Workerd readiness deadline starts."""
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import tomllib

from test_lifecycle_staged_admission import BINDING_ENV, qualification_worker_config


class ColdWorkerBuild(unittest.TestCase):
    def test_builds_once_for_each_source_and_feature_set(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            origins = [root / "current", root / "previous"]
            for source in origins:
                crate = source / "crates/worker"
                crate.mkdir(parents=True)
                (crate / "wrangler.toml").write_text(
                    'name="fixture"\nmain = "build/worker/shim.mjs"\n'
                    '[build]\ncommand = "worker-build --release --locked"\n'
                    '[durable_objects]\nbindings = []\n'
                )

            def build(argv, *, cwd, env, check):
                self.assertTrue(check)
                output = Path(argv[argv.index("--out-dir") + 1])
                (output / "worker").mkdir(parents=True, exist_ok=True)
                (output / "worker/shim.mjs").write_text(str(cwd))

            with patch("test_lifecycle_staged_admission.subprocess.run", side_effect=build) as runner:
                cache = {}
                for src, preview in ((origins[0], False), (origins[0], True), (origins[1], True)):
                    config = qualification_worker_config(src, preview, root, cache, {}, {})
                    settings = tomllib.loads(config.read_text())
                    self.assertNotIn("build", settings)
                    self.assertIn("durable_objects", settings)
                    self.assertEqual((config.parent / settings["main"]).read_text(), str(src / "crates/worker"))
                    self.assertEqual("--features" in runner.call_args.args[0], preview)
                    self.assertEqual(config, qualification_worker_config(src, preview, root, cache, {}, {}))
                self.assertEqual(runner.call_count, 3)

                key = BINDING_ENV["harness_revision"]
                binding = {key: "a" * 40}
                configured = qualification_worker_config(origins[0], True, root, cache, binding, {})
                runtime = qualification_worker_config(origins[0], True, root, cache, {}, binding)
                self.assertNotEqual(configured, runtime)
                self.assertNotIn("vars", tomllib.loads(configured.read_text()))
                self.assertEqual(tomllib.loads(runtime.read_text())["vars"], binding)
                self.assertEqual(runner.call_args.kwargs["env"], {})
                self.assertEqual(runner.call_count, 5)

                runner.side_effect = subprocess.CalledProcessError(1, "worker-build")
                with self.assertRaises(subprocess.CalledProcessError):
                    qualification_worker_config(origins[1], False, root, cache, {}, {})
                self.assertEqual(len(cache), 5)
