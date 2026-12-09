"""Install and restart copies of the private native pool monitor."""

import argparse
from contextlib import contextmanager
import importlib.util
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
import textwrap
import time
import unittest
from unittest.mock import patch


PACKAGE = Path(__file__).resolve().parents[1] / "integrations/native-pool"
SOURCES = ("observe.py", "sentry.py", "health_signals.py", "test_health_signals.py", "slot_capacity.py")


class InstallTest(unittest.TestCase):
    monitor = None

    def setUp(self):
        if self.monitor is None:
            self.skipTest("supply --monitor-dir to test the private monitor copy")
        self.pool = Path(self.enterContext(TemporaryDirectory()))
        self.fixture = self.pool / "monitor"
        self.fixture.mkdir(mode=0o700)
        for name in SOURCES:
            shutil.copy2(self.monitor / name, self.fixture / name)
        self.observe = self.fixture / "observe.py"
        self.sentry = self.fixture / "sentry.py"
        self.observe.chmod(0o700)
        self.helper = self.fixture / "observer_sweep.py"
        self.operator_files = {
            "monitor.lock": "old lock contents",
            "supervision.ndjson": '{"at":"old","alerts":[]}\n',
            "health.ndjson": '{"at":"old"}\n',
            "identity.json": "inert fixture marker",
            "stop": "operator stop",
        }
        for name, content in self.operator_files.items():
            (self.fixture / name).write_text(content)

    def install(self, *args):
        return subprocess.run([sys.executable, "-B", str(PACKAGE / "install_observer_sweep.py"),
                               *args, str(self.fixture)], capture_output=True, text=True, timeout=10)

    def installed(self, *args):
        result = self.install("install", *args)
        self.assertEqual(result.returncode, 0, result.stderr)
        return Path(result.stdout.strip().splitlines()[-1])

    def verify_sources(self):
        result = subprocess.run([sys.executable, "-B", str(self.sentry), "--test"],
                                capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        for name in self.operator_files:
            self.assertEqual((self.fixture / name).read_text(), self.operator_files[name])
        self.assertEqual(stat.S_IMODE(self.observe.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.helper.stat().st_mode), 0o600)

    def test_cold_install_and_rollback_preserve_operator_state_and_modes(self):
        baseline = {name: ((self.fixture / name).read_bytes(), (self.fixture / name).stat().st_ino)
                    for name in SOURCES}
        backup = self.installed()
        self.assertEqual(stat.S_IMODE(backup.stat().st_mode), 0o700)
        self.verify_sources()
        result = self.install("rollback", "--backup", str(backup))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.helper.exists())
        self.assertEqual(stat.S_IMODE(self.observe.stat().st_mode), 0o700)
        for name, (before, inode) in baseline.items():
            file = self.fixture / name
            self.assertEqual(file.read_bytes(), before)
            if name not in {"observe.py", "sentry.py"}:
                self.assertEqual(file.stat().st_ino, inode)
        for name, content in self.operator_files.items():
            self.assertEqual((self.fixture / name).read_text(), content)

    def test_rollback_refuses_interleaved_role_update_then_restores_in_reverse_order(self):
        baseline = self.observe.read_bytes()
        backup = self.installed()
        installed = self.observe.read_bytes()
        later = installed + b"\n# Later observer role update.\n"
        self.observe.write_bytes(later)
        before = {name: (self.fixture / name).read_bytes()
                  for name in ("observe.py", "sentry.py", "observer_sweep.py")}
        rejected = self.install("rollback", "--backup", str(backup))
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("observe.py", rejected.stderr)
        self.assertEqual({name: (self.fixture / name).read_bytes() for name in before}, before)
        self.verify_sources()

        # Use the later change's verified rollback first.
        self.observe.write_bytes(installed)
        result = self.install("rollback", "--backup", str(backup))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.observe.read_bytes(), baseline)
        undo = Path(result.stdout.strip().splitlines()[-1])
        result = self.install("rollback", "--backup", str(undo))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.observe.read_bytes(), installed)
        self.verify_sources()

    def test_install_in_git_worktree_patches_both_scripts(self):
        subprocess.run(["git", "-C", str(self.pool), "init", "-q"], check=True)
        previous = self.observe.read_bytes(), self.sentry.read_bytes()
        self.installed()
        self.assertNotEqual(self.observe.read_bytes(), previous[0])
        self.assertNotEqual(self.sentry.read_bytes(), previous[1])
        self.verify_sources()

    def test_patch_without_helper_fails_and_installer_rejects_missing_dependency(self):
        patch_file = PACKAGE / "observer-sweep.patch"
        command = ["git", "-C", str(self.fixture), "apply"]
        subprocess.run([*command, str(patch_file)], check=True)
        result = subprocess.run([sys.executable, "-B", str(self.sentry), "--test"],
                                capture_output=True, text=True, timeout=5)
        self.assertIn("No module named 'observer_sweep'", result.stderr)
        subprocess.run([*command, "-R", str(patch_file)], check=True)
        before = self.observe.read_bytes()
        (self.fixture / "slot_capacity.py").unlink()
        result = self.install("install")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("slot_capacity.py", result.stderr)
        self.assertFalse(self.helper.exists())
        self.assertEqual(self.observe.read_bytes(), before)

    def test_install_restores_original_sources_if_second_script_replace_fails(self):
        spec = importlib.util.spec_from_file_location("installer", PACKAGE / "install_observer_sweep.py")
        installer = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(installer)
        replace = Path.replace
        before = self.observe.read_bytes(), self.sentry.read_bytes()
        failures = []

        def fail_once(source, target):
            if target == self.sentry and not failures:
                failures.append(target)
                raise OSError("fixture replacement failed")
            return replace(source, target)

        with patch.object(Path, "replace", fail_once), self.assertRaisesRegex(
            OSError, "fixture replacement failed"
        ):
            installer.update(self.fixture)
        self.assertEqual(failures, [self.sentry])
        self.assertFalse(self.helper.exists())
        self.assertEqual((self.observe.read_bytes(), self.sentry.read_bytes()), before)
        self.assertEqual(stat.S_IMODE(self.observe.stat().st_mode), 0o700)
        self.assertEqual((self.fixture / "monitor.lock").read_text(), "old lock contents")

    def test_upgrade_and_rollback_restore_previous_sweep(self):
        prior = self.pool / "previous.patch"
        prior.write_bytes(subprocess.check_output(
            ["git", "show", "b6803bc5:integrations/native-pool/observer-sweep.patch"]))
        self.helper.write_bytes(subprocess.check_output(
            ["git", "show", "b6803bc5:integrations/native-pool/observer_sweep.py"]))
        self.helper.chmod(0o640)
        subprocess.run(["git", "-C", str(self.fixture), "apply", str(prior)], check=True)
        self.observe.chmod(0o700)
        before = self.observe.read_bytes(), self.sentry.read_bytes(), self.helper.read_bytes()
        failed = self.install("install")
        self.assertNotEqual(failed.returncode, 0)
        self.assertEqual((self.observe.read_bytes(), self.sentry.read_bytes(),
                          self.helper.read_bytes()), before)
        backup = self.installed("--previous-patch", str(prior))
        self.verify_sources()
        result = self.install("rollback", "--backup", str(backup))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.observe.read_bytes(), self.sentry.read_bytes(),
                          self.helper.read_bytes()), before)
        self.assertEqual(stat.S_IMODE(self.helper.stat().st_mode), 0o640)

    def test_detached_singleton_stop_install_restart_and_rollback(self):
        for role in ("implementation", "operations"):
            public = self.pool / "review" / role / "identity.json"
            public.parent.mkdir(parents=True)
            public.write_text('{"public_key": "fixture"}')
        # The installed observer uses a fixed per-user CLI path. Use a synthetic home.
        home = self.pool / "home"
        cli = home / ".local/bin/tix"
        cli.parent.mkdir(parents=True)
        cli.write_text("#!" + sys.executable + "\n" + textwrap.dedent("""\
            import json
            import os
            from pathlib import Path
            import sys
            import time
            args = sys.argv[1:]
            if args[:1] == ["--identity-file"]:
                args = args[2:]
            if args[:3] == ["session", "run", "--no-prompt"]:
                os.environ["SIGNED_FIXTURE"] = "bound"
                # Keep the wrapper as a distinct process with a child.
                import subprocess
                sys.exit(subprocess.call(args[4:]))
            if os.environ.get("SIGNED_FIXTURE") != "bound":
                sys.exit(2)
            if args[0] == "watch":
                while not Path("fixture-wake").exists():
                    time.sleep(0.02)
                Path("fixture-wake").unlink()
                print(json.dumps({"id": "waiting", "status": "open"}), flush=True)
                time.sleep(60)
            elif args[0] == "export":
                print(json.dumps({"@graph": [{"urn:tixology:vocab:tree": ["task"],
                                             "urn:tixology:vocab:id": ["waiting"]}]}))
            elif args[0] == "status":
                if Path("fixture-block-status").exists():
                    Path("fixture-status-started").touch()
                    while Path("fixture-block-status").exists():
                        time.sleep(0.02)
                print(json.dumps({"id": "waiting", "status": "open"}))
            elif args[0] == "comments":
                with open(os.path.expanduser("~/comment-cursors"), "a") as log:
                    print(args[-1], file=log)
                print(json.dumps({"updates": [], "cursor": 0, "next_cursor": None}))
            """))
        cli.chmod(0o700)
        (self.pool / "guardian.py").write_text(
            "def selected(*args): raise FileNotFoundError\nsigned_status = None\n")
        # Shorten only the sentry's wait between checks. Signals, locks,
        # wrapper, watch, PID files, and log writes use real processes.
        (home / "sitecustomize.py").write_text(textwrap.dedent("""\
            import os
            import sys
            import time
            if os.path.basename(sys.argv[0]) == "sentry.py" and "--test" not in sys.argv:
                sleep = time.sleep
                time.sleep = lambda seconds: sleep(0.2 if seconds == 60 else seconds)
            """))
        env = {"HOME": str(home), "PATH": os.defpath, "PYTHONPATH": str(home)}
        marker = self.fixture / "stop"
        latest = self.fixture / "latest.json"
        supervision = self.fixture / "supervision.ndjson"
        observer_command = [str(cli), "--identity-file", str(self.fixture / "identity.json"),
                            "session", "run", "--no-prompt", "--",
                            sys.executable, "-B", str(self.observe)]
        sentry_command = [sys.executable, "-B", str(self.sentry)]

        @contextmanager
        def detached(command, log):
            with (self.fixture / log).open("ab") as output:
                process = subprocess.Popen(["/usr/bin/nohup", *command], cwd=self.fixture,
                                           env=env, stdin=subprocess.DEVNULL, stdout=output,
                                           stderr=output, start_new_session=True)
            try:
                yield process
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=5)

        def wait_for(check, process=None):
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                if process is not None:
                    self.assertIsNone(process.poll())
                if result := check():
                    return result
                time.sleep(0.02)
            self.fail("timed out waiting for monitor readiness or exit")

        def exited(pid):
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return True
            return False

        def cycle(*, installed):
            after = latest.stat().st_mtime_ns if latest.exists() else 0
            watch_file = self.fixture / "watch.pid"
            old_watch = watch_file.read_text() if watch_file.exists() else None
            with detached(observer_command, "session.log") as session:
                (self.fixture / "session.pid").write_text(str(session.pid))
                wait_for(lambda: latest.exists() and latest.stat().st_mtime_ns > after, session)
                status = json.loads(latest.read_text())["tix"]["waiting"]
                self.assertEqual(status["status"], "open")
                self.assertEqual("status_sampled_at" in status, installed)
                if installed:
                    self.assertTrue(status["comments_complete"])
                observer = int((self.fixture / "observer.pid").read_text())
                def new_watch():
                    pid = watch_file.read_text() if watch_file.exists() else ""
                    return pid if pid != old_watch else None

                watch = int(wait_for(new_watch, session))
                self.assertNotEqual(observer, session.pid)
                self.assertFalse(exited(observer))
                self.assertFalse(exited(watch))
                self.assertEqual(os.getpgid(observer), session.pid)
                self.assertEqual(os.getpgid(watch), session.pid)

                count = len(supervision.read_text().splitlines())
                # With the stop marker still present, a detached sentry exits
                # successfully without supervising. Clear it before the restart.
                with detached(sentry_command, "sentry.log") as stopped:
                    self.assertEqual(stopped.wait(timeout=5), 0)
                self.assertEqual(len(supervision.read_text().splitlines()), count)
                marker.unlink()
                with detached(sentry_command, "sentry.log") as sentry:
                    def new_supervision():
                        rows = supervision.read_text().splitlines()
                        return json.loads(rows[-1]) if len(rows) > count else None

                    self.assertEqual(wait_for(new_supervision, sentry)["alerts"], [])
                    self.assertEqual(int((self.fixture / "sentry.pid").read_text()), sentry.pid)
                    self.assertEqual(os.getpgid(sentry.pid), sentry.pid)
                    marker.touch()
                    self.assertEqual(sentry.wait(timeout=5), 0)
                    self.assertTrue(exited(sentry.pid))

                if installed:
                    release = self.fixture / "fixture-block-status"
                    release.touch()
                    (self.fixture / "fixture-wake").touch()
                    wait_for((self.fixture / "fixture-status-started").exists, session)
                    os.kill(observer, signal.SIGTERM)
                    self.assertIsNone(session.poll())
                    release.unlink()
                else:
                    os.kill(observer, signal.SIGTERM)
                self.assertEqual(session.wait(timeout=8), 0)
                wait_for(lambda: exited(observer) and exited(watch))
                return session.pid, observer, watch, sentry.pid

        old = cycle(installed=False)
        locks = {name: (self.fixture / name).stat().st_ino
                 for name in ("monitor.lock", "sentry.lock")}
        backup = self.installed()
        changed = cycle(installed=True)
        result = self.install("rollback", "--backup", str(backup))
        self.assertEqual(result.returncode, 0, result.stderr)
        restored = cycle(installed=False)
        self.assertEqual(len(set(old + changed + restored)), 12)
        self.assertEqual({name: (self.fixture / name).stat().st_ino for name in locks}, locks)
        self.assertEqual((home / "comment-cursors").read_text().splitlines(), ["0"] * 4)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--monitor-dir", type=Path)
    options, remaining = parser.parse_known_args()
    InstallTest.monitor = options.monitor_dir
    unittest.main(argv=[sys.argv[0], *remaining])
