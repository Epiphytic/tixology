"""Exercise reviewer restart with disposable process groups."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "integrations/native-pool"))
import reviewer_registration

BROKER = """
from pathlib import Path
import subprocess
import sys

with subprocess.Popen([sys.executable, "-c", sys.argv[1], sys.argv[2]]) as child:
    Path(sys.argv[3]).write_text(str(child.pid))
    child.wait()
"""
REVIEWER = """
import fcntl
import os
from pathlib import Path
import sys
import time

import reviewer_registration
if "REVIEWER_FIXTURE_NO_PS" in os.environ:
    from restart_fixture_identity import process_start
    reviewer_registration.process_start = process_start
publish = reviewer_registration.publish

record = Path(sys.argv[1])
with record.with_suffix(".lock").open("a") as lock:
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    publish(record)
    time.sleep(60)
"""


if "REVIEWER_FIXTURE_NO_PS" in os.environ:
    from restart_fixture_identity import process_start
    reviewer_registration.process_start = process_start


class RestartTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.record = Path(directory.name) / "listener.json"

    def launch(self, reviewer=REVIEWER):
        paths = [Path(reviewer_registration.__file__).parent, Path(__file__).resolve().parent]
        env = dict(os.environ, PYTHONPATH=os.pathsep.join(map(str, paths)))
        child_file = self.record.parent / f"child-{time.monotonic_ns()}"
        process = subprocess.Popen(
            [sys.executable, "-c", BROKER, reviewer, str(self.record), str(child_file)],
            env=env, start_new_session=True,
        )
        self.addCleanup(self.kill_fixture, process, child_file)
        return process

    @staticmethod
    def kill_fixture(process, child_file):
        if child_file.exists():
            child = int(child_file.read_text())
            try:
                if os.getpgid(child) == process.pid:
                    os.kill(child, signal.SIGKILL)
            except ProcessLookupError:
                pass
        process.kill()
        process.wait(timeout=5)

    def await_record(self, process):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if self.record.exists():
                record = json.loads(self.record.read_text())
                if record["session"]["pid"] == process.pid:
                    return record
            time.sleep(0.05)
        self.fail("disposable reviewer did not register")

    def test_restart_collects_orphan_holding_lock(self):
        original = self.launch()
        child = self.await_record(original)
        original.kill()
        original.wait(timeout=5)
        self.assertEqual(reviewer_registration.identity(child["pid"]), {
            key: child[key] for key in ("pid", "state", "process_start")
        })
        reviewer_registration.stop_registered(self.record)
        self.assertEqual(reviewer_registration.process_start(child["pid"]), "")
        self.await_record(self.launch())

    def test_wait_rejects_replacement_that_cannot_acquire_listener_lock(self):
        old = self.launch()
        self.await_record(old)
        failed = self.launch()
        with self.assertRaisesRegex(RuntimeError, "exited before preflight"):
            reviewer_registration.await_registration(self.record, failed, timeout=5)
        self.assertEqual(json.loads(self.record.read_text())["session"]["pid"], old.pid)

    def test_wait_accepts_only_replacement_registration(self):
        old = self.launch()
        self.await_record(old)
        reviewer_registration.stop_registered(self.record)
        replacement = self.launch()
        reviewer_registration.await_registration(self.record, replacement, timeout=5)
        self.assertEqual(json.loads(self.record.read_text())["session"]["pid"], replacement.pid)

    def test_restart_refuses_mismatched_orphan(self):
        original = self.launch()
        child = self.await_record(original)
        original.kill()
        original.wait(timeout=5)
        self.record.write_text(json.dumps({**child, "process_start": "reused PID"}))
        with self.assertRaises(RuntimeError):
            reviewer_registration.stop_registered(self.record)
        self.assertTrue(reviewer_registration.process_start(child["pid"]))


if __name__ == "__main__":
    unittest.main()
