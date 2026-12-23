"""Guard the qualification runner against silent skips and detached processes."""
from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
from subprocess import TimeoutExpired
from unittest.mock import patch
import os
import signal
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

    def test_all_fixtures_require_positive_markers_on_each_host(self):
        args = SimpleNamespace(native="native", cli="cli", conversation_cli="chat",
                               broker="broker", worker_config="config")
        for host in ("sqlite", "workerd"):
            stages = list(fixtures(host, args))
            self.assertEqual([stage[0] for stage in stages], [
                "iam_chat_browser", "iam_chat_attachments", "iam_artifact_exchange",
                "iam_agent_sessions", "iam_browser_recording", "artifact_retention_audit",
                "workspace_collection_cleanup", "ticket_ci_receipts",
            ])
            for name, _, _, markers in stages:
                with self.subTest(host=host, fixture=name):
                    self.assertTrue(markers)
                    self.assertTrue(all(marker.startswith("^") for marker in markers))
                    with self.assertRaisesRegex(RuntimeError, "omitted required"):
                        require_markers("generic success", markers)

    def test_mac_marker_probe_stderr_fails_without_disclosing_output(self):
        from hac17_qualification import marked_processes
        result = SimpleNamespace(returncode=1, stdout="private content", stderr="private diagnostic")
        with patch("hac17_qualification.sys.platform", "darwin"), patch(
            "hac17_qualification.subprocess.run", return_value=result,
        ):
            with self.assertRaisesRegex(OSError, "^could not inspect fixture process markers$"):
                marked_processes({123}, "fixture")

    def test_failed_fallback_group_lookup_is_retried(self):
        from hac17_qualification import group_members
        with tempfile.TemporaryDirectory(prefix="h17-", dir="/tmp") as temp:
            root = Path(temp)
            record = root / "child"
            existing = snapshot()

            def unavailable():
                if record.exists() and record.stat().st_size:
                    raise TimeoutExpired("ps", 5)
                return existing

            first = True
            def intermittently_unavailable(group):
                nonlocal first
                if first:
                    first = False
                    raise TimeoutExpired("ps group", 5)
                return group_members(group)

            try:
                with patch("hac17_qualification.snapshot", side_effect=unavailable), patch(
                    "hac17_qualification.group_members", side_effect=intermittently_unavailable,
                ):
                    with self.assertRaisesRegex(RuntimeError, "process inventory"):
                        bounded(["/bin/sh", "-c", '/bin/sleep 60 & printf "%s" "$!" > "$1"',
                                 "fixture", str(record)], fixture_environment(root), root, 10)
                self.assertFalse(int(record.read_text()) in snapshot(), "fixture child is still alive")
            finally:
                if record.exists() and (pid := int(record.read_text())) in snapshot():
                    os.kill(pid, signal.SIGKILL)

    def test_group_signal_permission_race_keeps_original_timeout(self):
        with tempfile.TemporaryDirectory(prefix="h17-", dir="/tmp") as temp:
            root = Path(temp)
            record = root / "child"
            try:
                with patch("hac17_qualification.os.killpg", side_effect=PermissionError):
                    with self.assertRaises(TimeoutError):
                        bounded(["/bin/sh", "-c", 'printf "%s" "$$" > "$1"; exec /bin/sleep 60',
                                 "fixture", str(record)], fixture_environment(root), root, .2)
                self.assertFalse(int(record.read_text()) in snapshot(), "fixture child is still alive")
            finally:
                if record.exists() and (pid := int(record.read_text())) in snapshot():
                    os.kill(pid, signal.SIGKILL)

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

    def test_fast_exit_same_group_without_visible_marker(self):
        with tempfile.TemporaryDirectory(prefix="h17-", dir="/tmp") as temp:
            root = Path(temp)
            record = root / "child"
            try:
                with patch("hac17_qualification.marked_processes", return_value=set()):
                    with self.assertRaisesRegex(RuntimeError, "live descendant"):
                        bounded(["/bin/sh", "-c", '/bin/sleep 60 & printf "%s" "$!" > "$1"',
                                 "fixture", str(record)], fixture_environment(root), root, 10)
                self.assertFalse(int(record.read_text()) in snapshot(), "fixture child is still alive")
            finally:
                if record.exists() and (pid := int(record.read_text())) in snapshot():
                    os.kill(pid, signal.SIGKILL)

    def test_single_final_snapshot_timeout_retries_detached_discovery(self):
        with tempfile.TemporaryDirectory(prefix="h17-", dir="/tmp") as temp:
            root = Path(temp)
            record = root / "child"
            code = """
from pathlib import Path
import subprocess, sys
child = subprocess.Popen([sys.executable, "-c", "from time import sleep; sleep(60)"], start_new_session=True)
Path(sys.argv[1]).write_text(str(child.pid))
"""
            original = snapshot()
            failed = False

            def late_snapshot():
                nonlocal failed
                if record.exists() and not failed:
                    failed = True
                    raise TimeoutExpired("ps", 5)
                return snapshot() if failed else original

            try:
                with patch("hac17_qualification.snapshot", side_effect=late_snapshot):
                    with self.assertRaises(RuntimeError):
                        bounded([sys.executable, "-c", code, str(record)], fixture_environment(root), root, 10)
                self.assertFalse(int(record.read_text()) in snapshot(), "fixture child is still alive")
            finally:
                if record.exists() and (pid := int(record.read_text())) in snapshot():
                    os.kill(pid, signal.SIGKILL)

    def test_same_birth_retries_timeout(self):
        from hac17_qualification import same_birth
        with patch("hac17_qualification.subprocess.run", side_effect=[
            TimeoutExpired("ps", 2), SimpleNamespace(returncode=0, stdout="fixture birth", stderr=""),
        ]) as ps:
            self.assertTrue(same_birth(123, "fixture birth"))
            self.assertEqual(ps.call_count, 2)

    def test_unavailable_snapshots_still_escalate_for_same_group_children(self):
        for leader in ("live", "exited"):
            with self.subTest(leader=leader), tempfile.TemporaryDirectory(prefix="h17-", dir="/tmp") as temp:
                root = Path(temp)
                record = root / "child"
                original = snapshot()

                def unavailable():
                    if record.exists() and record.stat().st_size:
                        raise TimeoutExpired("ps", 5)
                    return original

                command = (
                    """ /bin/sh -c 'trap "" INT TERM; exec /bin/sleep 60' & """
                    'printf "%s" "$!" > "$1"; ' + ("wait" if leader == "live" else "exit 0")
                )
                try:
                    with patch("hac17_qualification.snapshot", side_effect=unavailable):
                        with self.assertRaisesRegex(RuntimeError, "process inventory"):
                            bounded(["/bin/sh", "-c", command, "fixture", str(record)],
                                    fixture_environment(root), root, 10)
                    self.assertFalse(int(record.read_text()) in snapshot(), "fixture child is still alive")
                finally:
                    if record.exists() and (pid := int(record.read_text())) in snapshot():
                        os.kill(pid, signal.SIGKILL)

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
