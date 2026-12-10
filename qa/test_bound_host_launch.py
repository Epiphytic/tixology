"""Check exclusive launcher ownership of a bound host receipt."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

SCRIPTS = Path(__file__).resolve().parents[1] / "integrations/agent-turn/scripts"
DRIVER = """
import importlib.util
import json
import os
from pathlib import Path
import sys

scripts, directory, role = sys.argv[1:]
sys.path.insert(0, scripts)
spec = importlib.util.spec_from_file_location("launcher", Path(scripts) / "agent-launch.py")
launcher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(launcher)
directory = Path(directory)
path = directory / "binding.json"
binding = json.loads(path.read_text())
env = {name: value for name, value in os.environ.items() if not name.startswith("TIXOLOGY_")}
binary = str(directory / "fixture-tix")
env.update(TIXOLOGY_TURN_BINDING=str(path), TIXOLOGY_TURN_BINARY=binary,
           TIXOLOGY_SESSION_SOCKET="fixture", TIXOLOGY_SESSION_CAPABILITY="fixture",
           TIXOLOGY_PROFILE="fixture", PYTHONDONTWRITEBYTECODE="1")
command = [sys.executable, str(directory / "host.py"), str(directory), role]
if role == "stalled":
    import time
    def delay_receipt(*_args, **_kw):
        (directory / "receipt-stalled").touch()
        time.sleep(8)
    launcher.LeaseHeartbeat.record = delay_receipt
try:
    raise SystemExit(launcher.launch(binary, "--attached-host", command,
                                    env, activity_host=command, binding=binding))
except ValueError as error:
    print(error, file=sys.stderr)
    raise SystemExit(1)
"""

HOST = """\
import os
from pathlib import Path
import subprocess
import sys
import time

root, role = Path(sys.argv[1]), sys.argv[2]
if role == "descendant":
    (root / "descendant").touch()
    deadline = time.monotonic() + 8
    while not (root / "descendant.stop").exists() and time.monotonic() < deadline:
        time.sleep(0.02)
elif role == "detached":
    subprocess.Popen([sys.executable, __file__, str(root), "descendant"],
                     close_fds=False, start_new_session=True, stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    raise SystemExit(6)
elif role in ("parent", "stalled"):
    marker = root / "host-pid"
    pending = marker.with_suffix(".tmp")
    pending.write_text(str(os.getpid()))
    pending.replace(marker)
    sys.stdin.read()
    raise SystemExit(6)
else:
    raise SystemExit(7)
"""

CLI = """\
#!/bin/sh
case "$1 $2" in
  "credentials attach") printf '%s\\n' "$4" >> "$(dirname "$0")/attached"; exit 0 ;;
  "credentials gc") exit 0 ;;
  *) exit 1 ;;
esac
"""


class BoundHostLaunch(unittest.TestCase):
    def fixture(self, directory):
        root = Path(directory)
        (root / "binding.json").write_text('{"project":"dev","ticket":"fixture","claim":"test"}')
        cli = root / "fixture-tix"
        cli.write_text(CLI)
        cli.chmod(0o700)
        (root / "host.py").write_text(HOST)
        return root, [sys.executable, "-c", DRIVER, str(SCRIPTS), directory]

    def check_contention(self, *, stop_launcher):
        with tempfile.TemporaryDirectory() as directory:
            root, args = self.fixture(directory)
            receipt = root / "binding.json.exit.json"
            host_pid = root / "host-pid"
            attach = root / "attached"

            with subprocess.Popen([*args, "parent"], stdin=subprocess.PIPE) as parent:
                try:
                    deadline = time.monotonic() + 5
                    while not (receipt.exists() and host_pid.exists()) and time.monotonic() < deadline:
                        time.sleep(0.01)
                    self.assertTrue(host_pid.exists(), "attached wrapper must exec the real host")
                    running = receipt.read_bytes()
                    host = json.loads(running)
                    self.assertEqual(host["state"], "running")
                    self.assertEqual(host["supervisor_pid"], parent.pid)
                    self.assertEqual(host["pid"], int(host_pid.read_text()))
                    self.assertEqual(attach.read_text().splitlines(), [str(host["pid"])])
                    if stop_launcher:
                        parent.kill()
                        parent.wait(timeout=5)
                    nested = subprocess.run([*args, "nested"], capture_output=True, timeout=5)
                    self.assertEqual(nested.returncode, 1, nested.stderr)
                    self.assertIn(b"already has a bound host launcher", nested.stderr)
                    self.assertEqual(receipt.read_bytes(), running)
                    self.assertEqual(attach.read_text().splitlines(), [str(host["pid"])])
                finally:
                    parent.stdin.close()
                    parent.wait(timeout=5)

            deadline = time.monotonic() + 5
            while True:
                successor = subprocess.run([*args, "nested"], capture_output=True, timeout=5)
                if successor.returncode == 7 or time.monotonic() >= deadline:
                    break
                self.assertIn(b"already has a bound host launcher", successor.stderr)
                time.sleep(0.01)
            self.assertEqual(successor.returncode, 7, successor.stderr)
            self.assertEqual(json.loads(receipt.read_bytes())["exit_status"], 7)

    def test_competing_launcher_leaves_running_host_receipt_intact(self):
        self.check_contention(stop_launcher=False)

    def test_live_host_keeps_lock_after_launcher_dies(self):
        self.check_contention(stop_launcher=True)

    def test_detached_descendant_does_not_block_successor(self):
        with tempfile.TemporaryDirectory() as directory:
            root, args = self.fixture(directory)
            try:
                stopped = subprocess.run([*args, "detached"], capture_output=True, timeout=5)
                self.assertEqual(stopped.returncode, 6, stopped.stderr)
                deadline = time.monotonic() + 5
                while not (root / "descendant").exists() and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue((root / "descendant").exists())
                successor = subprocess.run([*args, "nested"], capture_output=True, timeout=5)
                self.assertEqual(successor.returncode, 7, successor.stderr)
            finally:
                (root / "descendant.stop").touch()

    def test_cleanup_removes_host_lock_and_claim_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / "claim-fixture"
            state.mkdir(mode=0o700)
            _, args = self.fixture(str(state))
            stopped = subprocess.run([*args, "nested"], capture_output=True, timeout=5)
            self.assertEqual(stopped.returncode, 7, stopped.stderr)
            for fixture in ("fixture-tix", "host.py", "attached"):
                (state / fixture).unlink()
            script = ("import sys; from pathlib import Path; sys.path.insert(0, sys.argv[1]); "
                      "from worker_loop import clean; clean(Path(sys.argv[2]))")
            subprocess.run([sys.executable, "-c", script, str(SCRIPTS), str(state / "binding.json")],
                           check=True, timeout=5)
            self.assertFalse(state.exists())

    def test_launcher_death_before_running_receipt_never_attaches_host(self):
        with tempfile.TemporaryDirectory() as directory:
            root, args = self.fixture(directory)
            with subprocess.Popen([*args, "stalled"], stdin=subprocess.PIPE) as launcher:
                try:
                    deadline = time.monotonic() + 5
                    while not (root / "receipt-stalled").exists() and time.monotonic() < deadline:
                        time.sleep(0.01)
                    self.assertTrue((root / "receipt-stalled").exists())
                    launcher.kill()
                    launcher.wait(timeout=5)
                    successor = subprocess.run([*args, "nested"], capture_output=True, timeout=5)
                    self.assertEqual(successor.returncode, 7, successor.stderr)
                    self.assertEqual(len((root / "attached").read_text().splitlines()), 1)
                    self.assertFalse((root / "host-pid").exists())
                finally:
                    launcher.stdin.close()

    def test_non_regular_lock_fails_without_hanging(self):
        with tempfile.TemporaryDirectory() as directory:
            root, args = self.fixture(directory)
            os.mkfifo(root / "binding.json.host.lock")
            result = subprocess.run([*args, "nested"], capture_output=True, timeout=3)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertFalse((root / "attached").exists())


if __name__ == "__main__":
    unittest.main()
