"""Qualify phased-worker credential isolation across a native local Codex upgrade."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from codex_hook_upgrade import Fixture

PREVIOUS_PHASED_PLUGIN = "725bb86d51e718effbb719a715418fd684892bef"


class PhasedWorkerUpgrade(unittest.TestCase):
    def test_upgrade_and_reinstall_preserve_slot_credentials(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Fixture(Path(directory))
            cli = fixture.root / "tix"
            cli.write_text(
                f"#!{sys.executable}\n"
                "import json, os, sys\n"
                "from pathlib import Path\n"
                "store = Path(os.environ.get('XDG_STATE_HOME', Path.home() / '.local/state'))\n"
                "pointer = json.loads(Path(os.environ['TIXOLOGY_IDENTITY_FILE']).read_text())\n"
                "signer = (store / pointer['profile']).read_text()\n"
                "cmd = sys.argv[1:]\n"
                "if cmd == ['pubkey']: print(signer)\n"
                "elif cmd == ['ready']: print('[]')\n"
                "elif cmd != ['session', 'check'] and cmd[:1] != ['credentials']: sys.exit(2)\n"
            )
            cli.chmod(0o700)
            slots = [fixture.workspace / f"slot-{number}" for number in (4, 5)]
            receipts = {}
            for slot, signer in zip(slots, ("a" * 64, "b" * 64)):
                slot.mkdir(mode=0o700)
                pointer = {"profile": "builder", "public_key": signer}
                (slot / "identity.json").write_text(json.dumps(pointer))
                store = slot / ".local/state"
                if slot == slots[0]:
                    store = slot / "explicit-store"
                    (slot / "guardian-runtime.json").write_text(json.dumps({"XDG_STATE_HOME": str(store)}))
                store.mkdir(parents=True)
                (store / pointer["profile"]).write_text(signer)
                (slot / "private-archive").mkdir(mode=0o700)
                (slot / "private-archive" / "record").write_text(slot.name)
                receipts[slot] = fixture.root / f"{slot.name}-original.json"
                receipts[slot].write_text(json.dumps({"identity": pointer}))
            before = fixture.inventory(fixture.workspace)

            def launch(plugin, slot, expected=None, *, select_other_store=False):
                config = slot / "guardian-runtime.json"
                env = {**fixture.env, "HOME": str(slot), "TIXOLOGY_TURN_BINARY": str(cli),
                       "TIXOLOGY_IDENTITY_FILE": str(slot / "identity.json"),
                       "TIXOLOGY_SESSION_SOCKET": "/fixture/socket", "TIXOLOGY_SESSION_CAPABILITY": "fixture"}
                if config.exists():
                    env.update(json.loads(config.read_text()))
                if select_other_store:
                    other = slots[1] if slot == slots[0] else slots[0]
                    env["XDG_STATE_HOME"] = str(other / (".local/state" if other == slots[1] else "explicit-store"))
                marker = fixture.root / "host-started"
                marker.unlink(missing_ok=True)
                args = [] if expected is None else ["--expected-signer", expected]
                result = subprocess.run(
                    [sys.executable, plugin / "scripts/agent-launch.py", "--in-session", *args,
                     "--", "/usr/bin/touch", marker], cwd=slot, env=env,
                    capture_output=True, text=True, timeout=15,
                )
                self.assertEqual(result.returncode == 0, marker.exists(), result.stderr)
                return result

            old = fixture.install(PREVIOUS_PHASED_PLUGIN).parents[1]
            self.assertEqual(old.name, "0.13.6")
            # The predecessor admits a valid session selected through the other slot's store.
            self.assertEqual(launch(old, slots[0], select_other_store=True).returncode, 0)
            self.assertEqual(fixture.inventory(fixture.workspace), before)
            for _ in range(2):
                plugin = fixture.install(os.environ.get("TEST_PLUGIN_REVISION", "HEAD")).parents[1]
                for slot in slots:
                    expected = json.loads(receipts[slot].read_text())["identity"]["public_key"]
                    good = launch(plugin, slot, expected)
                    self.assertEqual(good.returncode, 0, good.stderr)
                    swapped = launch(plugin, slot, expected, select_other_store=True)
                    self.assertNotEqual(swapped.returncode, 0)
                    self.assertIn("differs from the enrolled signer", swapped.stderr)
                self.assertEqual(fixture.inventory(fixture.workspace), before)


if __name__ == "__main__":
    unittest.main()
