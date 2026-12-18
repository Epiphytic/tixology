"""Run the supervisor guide's offline shell examples without a project."""
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


class Guide(unittest.TestCase):
    def test_offline_examples(self):
        path = Path(__file__).resolve().parents[1] / "docs/supervisor-setup.md"
        script, = re.findall(r"```sh\n# Offline examples\n(.*?)```", path.read_text(), re.S)
        with tempfile.TemporaryDirectory() as root:
            env = {"HOME": root, "PATH": os.environ["PATH"], "XDG_CONFIG_HOME": root,
                   "XDG_STATE_HOME": root, "CODEX_HOME": root}
            result = subprocess.run(["bash", "-eu", "-c", script], cwd=root, env=env,
                                    capture_output=True, text=True, check=True, timeout=15)
            plain, constrained, labels = map(json.loads, result.stdout.splitlines())
            self.assertNotIn("execution_requirements", plain)
            self.assertEqual(constrained["execution_requirements"], labels)
            self.assertEqual(set(labels), {"host.os", "host.arch", "harness", "llm", "network",
                                           "sandbox", "custom.cpu"})
            self.assertFalse(list(Path(root).rglob("auth.json")))
