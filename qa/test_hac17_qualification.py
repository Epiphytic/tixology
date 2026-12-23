"""Guard the qualification runner against silent skips and detached processes."""
from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
import sys
import tempfile
import unittest

from hac17_qualification import bounded, fixture_environment, require_markers
from host_resources import snapshot


class QualificationTests(unittest.TestCase):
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
import subprocess
import sys
processes = [
    subprocess.Popen([sys.executable, "-c", "from time import sleep; sleep(60)", sys.argv[1]],
                     start_new_session=True)
    for _ in range(4)
]
Path(sys.argv[1]).write_text(" ".join(str(process.pid) for process in processes))
"""
            with self.assertRaisesRegex(RuntimeError, "live descendant"):
                bounded([sys.executable, "-c", child, str(record)], fixture_environment(root), root, 10)
            for pid in map(int, record.read_text().split()):
                self.assertNotIn(pid, snapshot())

    def test_timeout_reaps_detached_descendant(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            record = root / "process"
            child = """
from pathlib import Path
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
