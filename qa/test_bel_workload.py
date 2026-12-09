"""Test the held job action outside GitHub with two local processes."""

import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest

ACTION = (
    Path(__file__).resolve().parent
    / "fixtures/bel-handoff-workload/.github/actions/hold/hold.cjs"
)
GATE = "8f3b72fe9817426ba8966b9cf3ff21be"


class WorkloadTest(unittest.TestCase):
    def test_active_and_post_require_separate_releases(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory = root / f"tix-bel-{GATE}"
            state = root / "state"
            env = dict(os.environ, TMPDIR=temporary, GITHUB_STATE=str(state), INPUT_GATE=GATE)
            env.pop("STATE_fixture_gate", None)
            for phase in ("active", "post"):
                if phase == "post":
                    self.assertEqual(state.read_text(), f"fixture_gate={GATE}\n")
                    env["STATE_fixture_gate"] = GATE
                with subprocess.Popen(["node", str(ACTION)], env=env) as process:
                    try:
                        entered = directory / f"{phase}.entered"
                        deadline = time.monotonic() + 5
                        while not entered.exists() and process.poll() is None:
                            if time.monotonic() >= deadline:
                                self.fail(f"{phase} did not enter its gate")
                            time.sleep(0.01)
                        self.assertTrue(entered.is_file())
                        self.assertIsNone(process.poll())
                        completed = directory / f"{phase}.complete"
                        self.assertFalse(completed.exists())
                        (directory / f"{phase}.release").touch()
                        self.assertEqual(process.wait(timeout=5), 0)
                        self.assertTrue(completed.is_file())
                    finally:
                        if process.poll() is None:
                            process.kill()


if __name__ == "__main__":
    unittest.main()
