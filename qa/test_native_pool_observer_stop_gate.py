"""Test the observer stop gate with disposable source files and processes."""
import json
from pathlib import Path
import runpy
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

INSTALLER = Path(__file__).resolve().parents[1] / "deploy/native-pool/install-reviewer-registration.py"
UPDATE = runpy.run_path(str(INSTALLER))["update"]
INSTALL = UPDATE.__globals__


class ObserverStopGate(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        root = Path(directory)
        self.pool = root / "pool"
        self.restore = root / "restore"
        self.backup = root / "backup"
        for base in (self.pool, self.restore):
            for name in INSTALL["SCRIPTS"]:
                path = base / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(f"version = {1 if base == self.pool else 2}\n")
        self.monitor = self.pool / "monitor"

    def test_managed_profile_refused_before_probe_backup_and_pause(self):
        key = "a" * 64
        pause = Mock()
        with patch.object(subprocess, "Popen") as probe:
            process = probe.return_value.__enter__.return_value
            task = INSTALL["OBSERVER_TASK"]
            process.communicate.return_value = (
                json.dumps({"id": task, "path": f"/task/{task}/", "tree": "task"}).encode(), None,
            )
            process.returncode = 0
            for profile in ("agent-" + "1" * 26, "tree-" + "A" * 24):
                with self.subTest(profile=profile):
                    (self.monitor / "identity.json").write_text(json.dumps({
                        "public_key": key, "profile": profile,
                    }))
                    with self.assertRaisesRegex(RuntimeError, "managed observer profile"):
                        UPDATE(self.pool, self.backup, self.restore,
                               lambda: INSTALL["observer_preflight"](self.monitor, key), pause)
        probe.assert_not_called()
        pause.assert_not_called()
        self.assertFalse(self.backup.exists())
        self.assertEqual((self.monitor / "observe.py").read_text(), "version = 1\n")

    def test_partial_pause_reports_backup_and_keeps_sources(self):
        pause = Mock(side_effect=subprocess.CalledProcessError(1, ["fixture-pause"]))
        with self.assertRaisesRegex(RuntimeError, "pause failed.*may be stopped.*backup"):
            UPDATE(self.pool, self.backup, self.restore, lambda: None, pause)
        self.assertEqual((self.backup / "monitor/observe.py").read_text(), "version = 1\n")
        self.assertEqual((self.monitor / "observe.py").read_text(), "version = 1\n")

    def test_publish_failure_restores_sources_and_reports_stopped_roles(self):
        publish = INSTALL["publish"]

        def fail_after_publish(source, pool, staging):
            publish(source, pool, staging)
            if source != self.backup:
                raise OSError("fixture publication error")

        with patch.dict(INSTALL, publish=fail_after_publish):
            with self.assertRaisesRegex(RuntimeError, "publication failed.*sources restored.*roles are stopped"):
                UPDATE(self.pool, self.backup, self.restore, lambda: None, Mock())
        self.assertEqual((self.monitor / "observe.py").read_text(), "version = 1\n")

    def test_lost_keeper_after_pause_prevents_publication(self):
        def custody(*, before_pause):
            if not before_pause:
                raise RuntimeError("keeper custody lost")

        pause = Mock()
        with self.assertRaisesRegex(RuntimeError, "keeper custody lost.*roles are stopped.*backup"):
            UPDATE(self.pool, self.backup, self.restore, lambda: custody, pause)
        pause.assert_called_once_with()
        self.assertEqual((self.backup / "monitor/observe.py").read_text(), "version = 1\n")
        self.assertEqual((self.monitor / "observe.py").read_text(), "version = 1\n")


if __name__ == "__main__":
    unittest.main()
