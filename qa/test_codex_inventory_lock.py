"""Exercise the worker startup lock selection without accessing a real profile."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

PLUGIN = Path(__file__).resolve().parents[1] / "integrations/agent-turn"
HELPER = PLUGIN / "scripts/codex_inventory_lock.py"


class InventoryLock(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.env = dict(HOME=str(self.root), TIXOLOGY_SESSION_INVENTORY="f" * 64,
                        TIXOLOGY_SESSION_SOCKET="mock", TIXOLOGY_SESSION_CAPABILITY="mock")

    def make_lock(self, base):
        directory = base / "tixology/credentials"
        directory.mkdir(mode=0o700, parents=True)
        path = directory / ("f" * 64 + ".lock")
        path.touch(mode=0o600)
        return path

    def invoke(self, expected=None):
        result = subprocess.run([sys.executable, "-B", HELPER], env=self.env,
                                text=True, capture_output=True, timeout=5)
        if expected is None:
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")
            self.assertNotIn("Traceback", result.stderr)
        else:
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), json.dumps(str(expected), ensure_ascii=False))

    def test_cli_state_config_home_precedence(self):
        self.invoke(self.make_lock(self.root / ".local/state"))
        self.env.update(XDG_STATE_HOME="relative", XDG_CONFIG_HOME=str(self.root / "config"))
        self.invoke(self.make_lock(Path(self.env["XDG_CONFIG_HOME"])))
        self.env["XDG_STATE_HOME"] = str(self.root / 'state 🛠 "dir"')
        self.invoke(self.make_lock(Path(self.env["XDG_STATE_HOME"])))

    def test_missing_unsafe_and_aliased_locks_are_refused(self):
        self.invoke()
        path = self.make_lock(self.root / ".local/state")
        path.chmod(0o644)
        self.invoke()
        path.chmod(0o600)
        other = path.with_suffix(".json")
        os.link(path, other)
        self.invoke()
        path.unlink()
        path.symlink_to(other)
        self.invoke()
        path.unlink()
        other.rename(path)
        path.parent.chmod(0o755)
        self.invoke()

    def test_requires_active_namespace_and_canonical_directory(self):
        path = self.make_lock(self.root / ".local/state")
        alias = self.root / "alias"
        alias.symlink_to(path.parent.parent.parent)
        self.env["XDG_STATE_HOME"] = str(alias)
        self.invoke()
        del self.env["XDG_STATE_HOME"]
        self.env["TIXOLOGY_SESSION_INVENTORY"] = "../unsafe"
        self.invoke()
        self.env["TIXOLOGY_SESSION_INVENTORY"] = "f" * 64
        del self.env["TIXOLOGY_SESSION_CAPABILITY"]
        self.invoke()

    def test_invalid_home_namespace_lock_and_owner(self):
        from unittest.mock import patch
        sys.path.insert(0, str(HELPER.parent))
        self.addCleanup(sys.path.pop, 0)
        import codex_inventory_lock as selector
        path = self.make_lock(self.root / ".local/state")
        with patch.object(selector.os, "getuid", return_value=os.getuid() + 1):
            with self.assertRaises(ValueError):
                selector.inventory_lock(self.env)
        path.write_bytes(b"unrelated")
        self.invoke()
        path.write_bytes(b"")
        self.env["HOME"] = "relative"
        self.invoke()
        self.env["HOME"] = str(self.root)
        self.env["TIXOLOGY_SESSION_INVENTORY"] = "f" * 63
        self.invoke()

    def test_failed_diagnostic_preserves_initial_error(self):
        from unittest.mock import patch
        sys.path.insert(0, str(HELPER.parent))
        self.addCleanup(sys.path.pop, 0)
        import codex_preflight as preflight
        with patch.object(sys, "platform", "darwin"), patch.object(
            preflight, "inventory_lock", return_value=self.root / "lock"
        ), patch.object(preflight, "exchange", side_effect=preflight.SigningPreflightBlocked("lost")):
            self.assertFalse(preflight.lock_denied(None))

    def test_startup_uses_only_the_lock(self):
        skill = (PLUGIN / "skills/phase-dependency-review/SKILL.md").read_text()
        block = skill.split('tix session run --no-prompt -- bash -eu -c ', 1)[1].split("' worker", 1)[0]
        self.assertIn('codex_inventory_lock.py', block)
        self.assertIn('permissions.builder.filesystem={ $inventory_lock =', block)
        self.assertNotIn('credentials/', block)


if __name__ == "__main__":
    unittest.main()
