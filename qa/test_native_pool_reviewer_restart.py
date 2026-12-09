"""Exercise reviewer restart with disposable process groups."""
import errno
import json
import os
from pathlib import Path
import runpy
import signal
import subprocess
import sys
import tempfile
from threading import Thread
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

STAGE = os.environ.get("NATIVE_POOL_REGISTRATION_FIXTURE")
SOURCE = (Path(STAGE) / "review" if STAGE else
          Path(__file__).resolve().parents[1] / "integrations/native-pool")
sys.path.insert(0, str(SOURCE))
import reviewer_registration

BROKER = """
from pathlib import Path
import subprocess
import sys

with subprocess.Popen([sys.executable, "-c", sys.argv[1], sys.argv[2]]) as child:
    Path(sys.argv[3]).write_text(str(child.pid))
    child.wait()
"""
REVIEWER = r"""
import fcntl
import os
from pathlib import Path
import subprocess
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
    if "REVIEWER_FIXTURE_WORKLOAD" in os.environ:
        workload_file = Path(os.environ["REVIEWER_FIXTURE_WORKLOAD"])
        workload_code = (
            "import os, signal, sys, time\n"
            "from pathlib import Path\n"
            "if 'REVIEWER_FIXTURE_IGNORE_TERM' in os.environ:\n"
            "    signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            "Path(sys.argv[1]).write_text(str(os.getpid()))\n"
            "time.sleep(60)\n"
        )
        workload = subprocess.Popen([sys.executable, "-c", workload_code, str(workload_file)])
        while not workload_file.exists():
            if workload.poll() is not None:
                raise RuntimeError("fixture workload exited before startup")
            time.sleep(0.01)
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

    def launch(self, reviewer=REVIEWER, workload_file=None, ignore_term=False):
        paths = [Path(reviewer_registration.__file__).parent, Path(__file__).resolve().parent]
        env = dict(os.environ, PYTHONPATH=os.pathsep.join(map(str, paths)))
        if workload_file is not None:
            env["REVIEWER_FIXTURE_WORKLOAD"] = str(workload_file)
        if ignore_term:
            env["REVIEWER_FIXTURE_IGNORE_TERM"] = "1"
        child_file = self.record.parent / f"child-{time.monotonic_ns()}"
        process = subprocess.Popen(
            [sys.executable, "-c", BROKER, reviewer, str(self.record), str(child_file)],
            env=env, start_new_session=True,
        )
        self.addCleanup(self.kill_fixture, process, child_file)
        Thread(target=process.wait, daemon=True).start()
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
                if record.get("session", {}).get("pid") == process.pid:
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

    def check_workload_restart(self, orphan):
        workload_file = self.record.with_suffix(".workload")
        original = self.launch(workload_file=workload_file)
        self.await_record(original)
        workload = int(workload_file.read_text())
        self.assertEqual(os.getpgid(workload), original.pid)
        self.addCleanup(self.kill_workload, original.pid, workload)
        if orphan:
            original.kill()
            original.wait(timeout=5)
        reviewer_registration.stop_registered(self.record)
        self.assertEqual(reviewer_registration.process_start(workload), "")
        self.await_record(self.launch())

    @staticmethod
    def kill_workload(group, pid):
        try:
            if os.getpgid(pid) == group:
                os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

    def test_restart_stops_reviewer_workload(self):
        self.check_workload_restart(orphan=False)

    def test_restart_stops_orphaned_reviewer_workload(self):
        self.check_workload_restart(orphan=True)

    @unittest.skipUnless(sys.platform == "darwin", "requires Darwin group probe semantics")
    def test_restart_retries_probe_during_unreaped_exit(self):
        original = subprocess.Popen(["/bin/sleep", "60"], start_new_session=True)
        self.addCleanup(original.wait, timeout=5)
        self.addCleanup(original.kill)
        self.record.write_text(json.dumps(reviewer_registration.identity(original.pid)))
        killpg = os.killpg
        errors = []
        stop_sent = False

        def probe(group, sig):
            nonlocal stop_sent
            self.assertEqual(group, original.pid)
            if sig == 0 and not errors:
                self.assertTrue(stop_sent)
                status = os.waitid(os.P_PID, group, os.WEXITED | os.WNOWAIT)
                self.assertEqual(status.si_status, signal.SIGTERM)
                try:
                    return killpg(group, sig)
                except PermissionError as error:
                    errors.append(error.errno)
                    raise
                finally:
                    original.wait(timeout=5)
            result = killpg(group, sig)
            if sig == signal.SIGTERM:
                stop_sent = True
            return result

        with patch.object(os, "killpg", side_effect=probe) as signal_group:
            reviewer_registration.stop_registered(self.record)
        self.assertEqual(errors, [errno.EPERM])
        self.assertEqual([call.args[1] for call in signal_group.call_args_list],
                         [signal.SIGTERM, 0, 0])
        self.await_record(self.launch())

    def test_restart_refuses_permission_error_without_verified_member(self):
        original = self.launch()
        record = self.await_record(original)
        with (patch.object(reviewer_registration, "process_start", return_value=""),
              patch.object(os, "killpg", side_effect=PermissionError(errno.EPERM, "probe"))
              as signal_group):
            with self.assertRaisesRegex(RuntimeError, "no verified registered member"):
                reviewer_registration.stop_registered(self.record)
        signal_group.assert_called_once_with(original.pid, 0)
        self.assertIsNone(original.poll())
        self.assertEqual(json.loads(self.record.read_text()), record)

    @unittest.skipUnless(STAGE, "requires the installed restart launcher")
    def test_installed_restart_does_not_launch_on_inconclusive_exit(self):
        original = self.launch()
        record = self.await_record(original)
        launcher = SOURCE / "restart-role.py"
        role = SOURCE / "implementation"
        role.mkdir()
        registered = role / "listener.json"
        registered.write_text(json.dumps(record))
        killpg = os.killpg
        stop = reviewer_registration.stop_registered
        popen = subprocess.Popen
        now = 0.0

        def advance(seconds):
            nonlocal now
            now += seconds

        clock = SimpleNamespace(monotonic=lambda: now, sleep=advance)

        def probe(group, sig):
            self.assertEqual(group, original.pid)
            if sig == 0:
                raise PermissionError(errno.EPERM, "probe")
            return killpg(group, sig)

        def launch_command(argv, *args, **kwargs):
            if Path(argv[0]).name == "ps":
                return popen(argv, *args, **kwargs)
            self.fail("restart launched a replacement before confirming exit")

        with (patch.object(os, "killpg", side_effect=probe) as signal_group,
              patch.object(reviewer_registration, "time", clock),
              patch.object(reviewer_registration, "stop_registered",
                           side_effect=lambda path: stop(path, timeout=0.2)),
              patch.object(subprocess, "Popen", side_effect=launch_command),
              patch.object(sys, "argv", [str(launcher), "implementation"])):
            with self.assertRaisesRegex(RuntimeError, "process group did not exit"):
                runpy.run_path(str(launcher), run_name="__main__")
        signals = [call.args[1] for call in signal_group.call_args_list]
        self.assertEqual(signals, [signal.SIGTERM, 0, 0, 0])
        self.assertEqual(now, 0.2)
        self.assertEqual(json.loads(registered.read_text()), record)

    def test_restart_refuses_group_without_verified_member(self):
        unrelated = self.launch()
        record = self.await_record(unrelated)
        self.record.write_text(json.dumps({**record, "pid": 2147483647, "session": {
            **record["session"], "process_start": "reused PID",
        }}))
        with self.assertRaises(RuntimeError):
            reviewer_registration.stop_registered(self.record)
        self.assertIsNone(unrelated.poll())

    def test_restart_times_out_while_workload_stays_in_group(self):
        workload_file = self.record.with_suffix(".workload")
        original = self.launch(workload_file=workload_file, ignore_term=True)
        self.await_record(original)
        workload = int(workload_file.read_text())
        self.addCleanup(self.kill_workload, original.pid, workload)
        with self.assertRaisesRegex(RuntimeError, "process group did not exit"):
            reviewer_registration.stop_registered(self.record, timeout=0.3)
        original.wait(timeout=5)
        self.assertEqual(os.getpgid(workload), original.pid)
        with self.assertRaisesRegex(RuntimeError, "no verified registered member"):
            reviewer_registration.stop_registered(self.record)


if __name__ == "__main__":
    unittest.main()
