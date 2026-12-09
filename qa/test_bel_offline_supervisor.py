"""Exercise the offline worker with the exact upstream broker and pool."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

UPSTREAM = os.environ.get("BEL_UPSTREAM_RUNNERS")
LAUNCH = """
from pathlib import Path
import sys
import bel_offline_supervisor as fixture

root = Path(sys.argv[1])
fixture.WORK = root / "workload"
fixture.WORK.mkdir()
config = {
    "mode": "standalone", "state_dir": str(root / "state"),
    "runtime_dir": sys.argv[2], "remote_worker": {"name": "offline"},
    "broker_port": 0, "installation": "bel-ci", "accounts": [],
    "poll_seconds": 1, "discovery_seconds": 1, "max_ready_listeners": 1,
}
raise SystemExit(fixture.serve(config, fixture.WORK))
"""


@unittest.skipUnless(UPSTREAM, "Set BEL_UPSTREAM_RUNNERS to the upstream scripts/runners path")
class OfflineSupervisorTest(unittest.TestCase):
    def test_admission_stays_held_through_post_cleanup(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            log = root / "supervisor.log"
            qa = Path(__file__).resolve().parent
            env = {**os.environ, "PYTHONPATH": os.pathsep.join((str(qa), UPSTREAM))}
            with log.open("w") as stream:
                process = subprocess.Popen(
                    [sys.executable, "-c", LAUNCH, str(root), UPSTREAM],
                    env=env, stdout=stream, stderr=subprocess.STDOUT,
                )
                try:
                    self.check_workload(root, process, log)
                finally:
                    if process.poll() is None:
                        process.terminate()
                    try:
                        process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
            self.assertEqual(process.returncode, 0, log.read_text())

    def check_workload(self, root, process, log):
        def wait_for(path, predicate=lambda path: path.exists()):
            deadline = time.monotonic() + 12
            while not predicate(path):
                if process.poll() is not None or time.monotonic() >= deadline:
                    status = root / "state/status.json"
                    snapshot = status.read_text() if status.exists() else ""
                    snapshot += "\n" + str([str(x.relative_to(root)) for x in root.rglob("*")])
                    self.fail(f"Timed out waiting for {path.name}\n{log.read_text()}\n{snapshot}")
                time.sleep(0.05)

        workload = root / "workload"
        wait_for(workload)
        (workload / "offer.tmp").write_text("job1")
        (workload / "offer.tmp").rename(workload / "offer")
        gate = workload / "job1"
        admission = root / "state/admission.json"

        def has_lease(path):
            if not path.exists():
                return False
            state = json.loads(path.read_text())
            return bool(state.get("lease") or state.get("leases"))

        wait_for(gate / "active.entered")
        self.assertTrue(has_lease(admission))
        (gate / "active.release").touch()
        wait_for(gate / "post.entered")
        self.assertTrue(has_lease(admission))
        self.assertFalse((gate / "cleanup.complete").exists())
        (gate / "post.release").touch()
        wait_for(gate / "cleanup.complete")
        wait_for(admission, lambda path: not has_lease(path))
        self.assertFalse((gate / "interrupted").exists())


if __name__ == "__main__":
    unittest.main()
