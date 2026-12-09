"""Reconcile the two checked operator source layouts with disposable files."""
from pathlib import Path
import importlib.util
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

repo = Path(__file__).resolve().parents[1]
package = repo / "integrations/native-pool"
spec = importlib.util.spec_from_file_location("sweep_installer", package / "install_observer_sweep.py")
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)


class Selection(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.monitor = self.root / "pool/monitor"
        self.monitor.mkdir(parents=True)

    def copy(self, source):
        for name in (*installer.SCRIPTS, *installer.DEPENDENCIES):
            shutil.copy2(source / name, self.monitor / name)

    def unchanged_after_failure(self):
        before = installer.source_receipt(self.monitor)
        with self.assertRaises((ValueError, subprocess.CalledProcessError)):
            installer.update(self.monitor)
        self.assertEqual(before, installer.source_receipt(self.monitor))
        self.assertFalse(list(self.monitor.glob(installer.BACKUP_PREFIX + "*")))

    def test_matches_scripts_even_if_legacy_pool_has_roster_module(self):
        self.copy(LEGACY)
        shutil.copy2(REGISTERED.parent / "builder_roster.py", self.monitor.parent)
        installer.update(self.monitor)
        self.assertTrue((self.monitor / installer.HELPER).is_file())

    def test_registered_dependency_missing_linked_or_mixed_layout(self):
        self.copy(REGISTERED)
        self.unchanged_after_failure()
        helper = self.monitor.parent / "builder_roster.py"
        helper.symlink_to(REGISTERED.parent / helper.name)
        self.unchanged_after_failure()
        helper.unlink()
        shutil.copy2(REGISTERED.parent / helper.name, helper)
        shutil.copy2(LEGACY / "sentry.py", self.monitor / "sentry.py")
        self.unchanged_after_failure()

    def test_ambiguous_identical_variants_fail(self):
        self.copy(LEGACY)
        duplicate = self.root / "package"
        shutil.copytree(package, duplicate)
        shutil.copyfile(package / "observer-sweep.patch", duplicate / "observer-sweep-roster.patch")
        with patch.object(installer, "PACKAGE", duplicate):
            self.unchanged_after_failure()


if __name__ == "__main__":
    LEGACY, REGISTERED = (Path(value).resolve() for value in sys.argv[1:3])
    unittest.main(argv=[sys.argv[0], *sys.argv[3:]])
