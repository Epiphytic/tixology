"""Exercise detached reassignment source installation in disposable runtimes."""
import fcntl
from hashlib import sha256
import json
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / "deploy/native-pool/install-detached-reassignment.py"
EXPIRY = ROOT / "integrations/native-pool/expired_reassignment.py"
LEGACY_SETTLED = ROOT / "qa/fixtures/expired_reassignment_settled_legacy.py.txt"
MODULE = "detached_reassignment.py"
RESERVATION = "detached-reassignment-reservation.json"
SNAPSHOT = ".detached-reassignment-rollback"

CRASH_AFTER_REPLACE = """
import os
from pathlib import Path
import runpy
import sys

name = sys.argv.pop(1)
sys.argv.pop(0)
runtime = Path(sys.argv[1])
replace = os.replace
def crash(source, target):
    replace(source, target)
    if Path(target) == runtime / name:
        os._exit(73)
os.replace = crash
runpy.run_path(sys.argv[0], run_name="__main__")
"""


class InstallerRollback(unittest.TestCase):
    def setUp(self):
        self.runtime = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.guardian = self.runtime / "guardian.py"
        self.guardian.write_text("def tick(n,now):\n    slot=root/f'slot-{n}'\n")
        self.guardian.chmod(0o751)
        self.expiry = self.runtime / EXPIRY.name
        shutil.copyfile(EXPIRY, self.expiry)
        self.expiry.chmod(0o640)

    def sources(self):
        return {
            path.name: (path.read_bytes(), stat.S_IMODE(path.stat().st_mode))
            for path in self.runtime.glob("*.py")
        }

    def install(self, *args, crash_after=None, status=0):
        command = [sys.executable, "-B"]
        if crash_after:
            command += ["-c", CRASH_AFTER_REPLACE, crash_after]
        result = subprocess.run([*command, str(INSTALLER), str(self.runtime), *args],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, status, result.stderr)
        return result.stderr

    def legacy_expiry(self):
        current = EXPIRY.read_text()
        return (current[:current.index("def settled(")] + LEGACY_SETTLED.read_text() + "\n\n"
                + current[current.index("def checkpoint_path("):]).encode()

    def test_install_replaces_reviewed_legacy_archive_helper_and_rolls_back(self):
        legacy = self.legacy_expiry()
        self.assertEqual(sha256(legacy).hexdigest(),
                         "e8241c336242d38270e3fc416aef629123e6a0cd9a909d02c1da0d0a46b61e3a")
        self.expiry.write_bytes(legacy)
        before = self.sources()
        self.install()
        self.assertEqual(self.expiry.read_bytes(), EXPIRY.read_bytes())
        self.install()
        self.install("--rollback")
        self.assertEqual(self.sources(), before)

    def test_upgrade_from_installed_legacy_snapshot_runs_rollback_then_install(self):
        self.install()
        legacy = self.legacy_expiry()
        legacy_entry = [legacy.hex(), stat.S_IMODE(self.expiry.stat().st_mode)]
        snapshot = self.runtime / SNAPSHOT
        _, _, payload = snapshot.read_bytes().partition(b"\n")
        phase, before, after = json.loads(payload)
        before[1] = after[1] = legacy_entry
        payload = json.dumps([phase, before, after]).encode()
        snapshot.write_bytes(sha256(payload).hexdigest().encode() + b"\n" + payload)
        self.expiry.write_bytes(legacy)
        self.install("--rollback")
        restored = self.sources()
        self.install()
        self.assertEqual(self.expiry.read_bytes(), EXPIRY.read_bytes())
        self.install("--rollback")
        self.assertEqual(self.sources(), restored)

    def test_install_refuses_unknown_expiry_prefix_before_writing(self):
        self.expiry.write_bytes(b"# unknown change\n" + self.expiry.read_bytes())
        before = self.sources()
        self.assertIn("unexpected expiry source", self.install(status=1))
        self.assertEqual(self.sources(), before)
        self.assertFalse((self.runtime / SNAPSHOT).exists())

    def test_first_install_rollback_restores_bytes_modes_and_missing_files(self):
        before = self.sources()
        self.install()
        self.install()
        self.install("--rollback")
        self.assertEqual(self.sources(), before)

    def test_repeat_install_keeps_immediate_pre_upgrade_sources(self):
        prior = self.runtime / MODULE
        prior.write_text("# Previously installed detached reassignment implementation\n")
        prior.chmod(0o750)
        before = self.sources()
        self.install()
        self.assertNotEqual(self.sources()[MODULE], before[MODULE])
        self.install()
        self.install("--rollback")
        self.assertEqual(self.sources(), before)

    def test_partial_install_can_be_resumed_or_rolled_back(self):
        baseline = self.sources()
        for retry in (False, True):
            with self.subTest(retry=retry):
                self.install(crash_after=MODULE, status=73)
                partial = self.sources()
                self.assertIn(MODULE, partial)
                self.assertEqual(partial["guardian.py"], baseline["guardian.py"])
                if retry:
                    self.install()
                    self.assertNotEqual(self.sources()["guardian.py"], baseline["guardian.py"])
                self.install("--rollback")
                self.assertEqual(self.sources(), baseline)

    def test_partial_rollback_can_be_resumed(self):
        before = self.sources()
        self.install()
        self.install("--rollback", crash_after="guardian.py", status=73)
        self.assertEqual(self.sources()["guardian.py"], before["guardian.py"])
        self.assertIn(MODULE, self.sources())
        self.install("--rollback")
        self.assertEqual(self.sources(), before)

    def test_refuses_committed_mode_drift_before_any_source_write(self):
        self.install()
        self.guardian.chmod(0o700)
        drifted = self.sources()
        for args in ((), ("--rollback",)):
            with self.subTest(args=args):
                self.assertIn("drift", self.install(*args, status=1))
                self.assertEqual(self.sources(), drifted)

    def test_partial_install_refuses_changes_outside_write_order(self):
        self.install()
        installed_guardian = self.guardian.read_bytes()
        self.install("--rollback")
        self.install(crash_after=MODULE, status=73)
        (self.runtime / MODULE).unlink()
        self.guardian.write_bytes(installed_guardian)
        drifted = self.sources()
        self.assertIn("drift", self.install("--rollback", status=1))
        self.assertEqual(self.sources(), drifted)

    def test_rollback_without_snapshot_preserves_preinstalled_module(self):
        shutil.copyfile(ROOT / "integrations/native-pool" / MODULE, self.runtime / MODULE)
        before = self.sources()
        self.assertIn("snapshot", self.install("--rollback", status=1))
        self.assertEqual(self.sources(), before)

    def test_invalid_snapshot_leaves_installed_sources_intact(self):
        self.install()
        installed = self.sources()
        snapshots = list(self.runtime.glob(".detached-reassignment-*"))
        self.assertEqual(len(snapshots), 1)
        snapshot = snapshots[0]
        self.assertEqual(stat.S_IMODE(snapshot.stat().st_mode), 0o600)
        snapshot.chmod(0o644)
        self.assertIn("private", self.install("--rollback", status=1))
        snapshot.chmod(0o600)
        snapshot.write_bytes(snapshot.read_bytes() + b" ")
        self.assertIn("checksum", self.install("--rollback", status=1))
        self.assertEqual(self.sources(), installed)

    def test_guardian_lock_and_reservation_still_block_rollback(self):
        self.install()
        installed = self.sources()
        with (self.runtime / "guardian.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.install("--rollback", status=1)
        slot = self.runtime / "slot-3"
        slot.mkdir()
        # A dangling reservation is still a fence.
        (slot / RESERVATION).symlink_to("missing")
        self.assertIn("reservations", self.install("--rollback", status=1))
        self.assertEqual(self.sources(), installed)
