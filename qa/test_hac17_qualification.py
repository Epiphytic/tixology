"""Guard the qualification runner against silent skips and detached processes."""
from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
from subprocess import TimeoutExpired
from unittest.mock import patch
import sys
import tempfile
import unittest

from types import SimpleNamespace

from hac17_qualification import fixtures, bounded, fixture_environment, require_markers
from host_resources import snapshot


class QualificationTests(unittest.TestCase):
    def test_collection_requires_pinned_hosts_and_evidence(self):
        args = SimpleNamespace(native="native", cli="cli", conversation_cli="chat",
                               broker="broker", worker_config="config")
        for host, option, value in [("sqlite", "--native", "native"),
                                    ("workerd", "--worker-config", "config")]:
            stages = {script: (flags, markers) for script, flags, _, markers in fixtures(host, args)}
            for script in ("artifact_retention_audit", "workspace_collection_cleanup"):
                self.assertIn(script, stages)
                flags, markers = stages[script]
                self.assertEqual(flags[flags.index(option) + 1], value)
                with self.assertRaisesRegex(RuntimeError, "omitted required"):
                    require_markers("generic success", markers)

    def test_requires_positive_scenario_markers(self):
        with self.assertRaisesRegex(RuntimeError, "omitted required"):
            require_markers("generic success\n", [r"^HAC17: paired chat$"])
        require_markers("HAC17: paired chat\n", [r"^HAC17: paired chat$"])

    def test_failure_tail_redacts_fixture_keys(self):
        with tempfile.TemporaryDirectory(prefix="h17-", dir="/tmp") as temp:
            root = Path(temp)
            diagnostics = StringIO()
            key = f"{9:064x}"
            with redirect_stderr(diagnostics), self.assertRaises(RuntimeError):
                bounded([sys.executable, "-c", f"print('diagnostic {key}'); raise SystemExit(1)"],
                        fixture_environment(root), root, 10)
            self.assertIn("diagnostic [redacted]", diagnostics.getvalue())
            self.assertNotIn(key, diagnostics.getvalue())

    def test_fast_clean_exit_with_detached_children_fails(self):
        with tempfile.TemporaryDirectory(prefix="h17-", dir="/tmp") as temp:
            root = Path(temp)
            record = root / "children"
            child = """
from pathlib import Path
from subprocess import TimeoutExpired
from unittest.mock import patch
import subprocess
import sys
processes = [
    subprocess.Popen([sys.executable, "-c", "from time import sleep; sleep(60)"],
                     start_new_session=True)
    for _ in range(4)
]
Path(sys.argv[1]).write_text(" ".join(str(process.pid) for process in processes))
"""
            try:
                with self.assertRaisesRegex(RuntimeError, "live descendant"):
                    bounded([sys.executable, "-c", child, str(record)], fixture_environment(root), root, 10)
            finally:
                import os
                import signal
                for pid in map(int, record.read_text().split()):
                    if pid in snapshot():
                        os.kill(pid, signal.SIGKILL)
            for pid in map(int, record.read_text().split()):
                self.assertNotIn(pid, snapshot())

    def test_snapshot_timeout_does_not_skip_cleanup(self):
        with tempfile.TemporaryDirectory(prefix="h17-", dir="/tmp") as temp:
            root = Path(temp)
            record = root / "child"
            child = """
from pathlib import Path
import os
import subprocess
import sys
from time import sleep
process = subprocess.Popen([sys.executable, "-c", "from time import sleep; sleep(60)"],
                           start_new_session=True)
sleep(.25)
Path(sys.argv[1]).write_text(f"{os.getpid()} {process.pid}")
sleep(60)
"""
            command = [sys.executable, "-c", child, str(record)]
            def failing_snapshot():
                if record.exists():
                    raise TimeoutExpired("ps", 5)
                return snapshot()
            with patch("hac17_qualification.snapshot", side_effect=failing_snapshot):
                with self.assertRaises((RuntimeError, TimeoutExpired)):
                    bounded(command, fixture_environment(root), root, 5)
            processes = set(map(int, record.read_text().split()))
            leftovers = processes.intersection(snapshot())
            if leftovers:
                # Keep the red test safe even against a broken supervisor.
                import os
                import signal
                for pid in leftovers:
                    os.kill(pid, signal.SIGKILL)
                self.fail("snapshot failure left fixture processes alive")

    def test_timeout_reaps_detached_descendant(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            record = root / "process"
            child = """
from pathlib import Path
from subprocess import TimeoutExpired
from unittest.mock import patch
import os
import subprocess
import sys
from time import sleep
process = subprocess.Popen([sys.executable, "-c", "from time import sleep; sleep(60)"],
                           start_new_session=True)
Path(sys.argv[1]).write_text(str(process.pid))
sleep(60)
"""
            with self.assertRaises(TimeoutError):
                bounded([sys.executable, "-c", child, str(record)], fixture_environment(root), root, 1)
            pid = int(record.read_text())
            self.assertNotIn(pid, snapshot())


if __name__ == "__main__":
    unittest.main()
