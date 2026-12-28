"""Check the trusted worker recipe without starting a container."""

import json
import unittest
from pathlib import Path


class WorkerConfig(unittest.TestCase):
    def test_shared_build_and_unprivileged_runtime(self):
        here = Path(__file__).resolve().parent
        config = json.loads((here / "devcontainer.json").read_text())
        ci = here.parents[1] / "integrations/agent-turn/skills/devcontainer-setup/assets"
        build = config["build"]
        self.assertEqual((here / build["context"]).resolve(), ci)
        self.assertEqual((here / build["dockerfile"]).resolve(), ci / "Dockerfile")
        self.assertTrue((ci / "Dockerfile").is_file())
        recipe = (ci / "Dockerfile").read_text()
        workflow = (here.parents[1] / ".github/workflows/phase-checks.yml").read_text()
        ci_checks = (here.parents[1] / "crates/ci-ops/src/migration/checks.rs").read_text()
        images = [line.split()[1] for line in recipe.splitlines() if line.startswith("FROM ghcr.io/")]
        self.assertEqual(len(set(images)), 2)
        for image in images:
            self.assertIn(image, ci_checks)
            self.assertIn("@sha256:", image)
        self.assertTrue(any(image in workflow for image in images))
        for command in ("rustup", "tix", "gcloud", "codex", "claude", "opencode", "agy", "gemini"):
            self.assertIn(command, recipe)
        for user in ("containerUser", "remoteUser"):
            self.assertEqual(config[user], "ubuntu")
        for key in ("CARGO_HOME", "npm_config_cache"):
            self.assertTrue(config["containerEnv"][key].startswith("/home/ubuntu/"))
        self.assertFalse(config.get("privileged"))
        self.assertFalse(config.get("mounts"))
        self.assertFalse(config.get("runArgs"))


if __name__ == "__main__":
    unittest.main()
