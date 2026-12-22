"""Check the trusted worker recipe without starting a container."""

import json
import unittest
from pathlib import Path


class WorkerConfig(unittest.TestCase):
    def test_shared_build_and_unprivileged_runtime(self):
        here = Path(__file__).resolve().parent
        config = json.loads((here / "devcontainer.json").read_text())
        ci = here.parents[1] / ".github" / "ci"
        build = config["build"]
        self.assertEqual((here / build["context"]).resolve(), ci)
        self.assertEqual((here / build["dockerfile"]).resolve(), ci / "Dockerfile")
        self.assertTrue((ci / "Dockerfile").is_file())
        for user in ("containerUser", "remoteUser"):
            self.assertEqual(config[user], "ubuntu")
        for key in ("CARGO_HOME", "npm_config_cache"):
            self.assertTrue(config["containerEnv"][key].startswith("/home/ubuntu/"))
        self.assertFalse(config.get("privileged"))
        self.assertFalse(config.get("mounts"))
        self.assertFalse(config.get("runArgs"))


if __name__ == "__main__":
    unittest.main()
