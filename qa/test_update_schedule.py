"""Use disposable user services and the installer GitHub fixture."""

import plistlib
import subprocess
import unittest

import test_codex_release_installer as fixture


class Schedule(unittest.TestCase):
    setUp = fixture.InstallerStage.setUp
    install = fixture.InstallerStage.install
    enable = fixture.InstallerStage.enable

    def test_poll_installs_once_and_skips_older(self):
        self.enable()
        self.install("--update-if-newer")
        self.assertTrue((self.state / "pending.json").exists())
        for tag in ("v1.2.3", "v1.1.10"):
            self.env["FIXTURE_RELEASE_TAG"] = tag
            self.calls.write_text("")
            self.install("--update-if-newer")
            self.assertEqual(len(self.calls.read_text().splitlines()), 1)

    def test_retry_plugin_after_failed_attestation(self):
        self.enable()
        self.install("--update-if-newer", mode="attestation")
        self.assertFalse((self.state / "pending.json").exists())
        self.install("--update-if-newer")
        self.assertTrue((self.state / "pending.json").exists())

    def schedule(self, *args, success=True):
        standalone = self.root / "setup.sh"
        standalone.write_bytes((fixture.ROOT / "setup.sh").read_bytes())
        result = subprocess.run(["bash", standalone, *args], env=self.env,
                                text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode == 0, success, result.stderr)
        return result

    def test_linux_timer(self):
        self.service_lifecycle("Linux")

    def test_macos_agent(self):
        self.service_lifecycle("Darwin")

    def service_lifecycle(self, platform):
        uname = self.root / "uname"
        uname.write_text(f"#!/bin/sh\necho {platform}\n")
        uname.chmod(0o700)
        for tool in ["launchctl", "systemctl"]:
            path = self.root / tool
            path.write_text('#!/bin/sh\necho "$@" >> "$HOME/services"\n')
            path.chmod(0o700)
        for interval in ("0", "-5", "one", "1.5"):
            self.schedule("--enable-auto-updates", interval, success=False)
        self.assertFalse((self.root / "services").exists())
        self.schedule("--enable-auto-updates")
        if platform == "Darwin":
            service = self.root / "Library/LaunchAgents/org.epiphytic.tix-update.plist"
            self.assertEqual(plistlib.loads(service.read_bytes())["StartInterval"], 3600)
        else:
            service = self.root / ".config/systemd/user/tix-update.timer"
            self.assertIn("OnUnitActiveSec=3600s", service.read_text())
        self.schedule("--enable-auto-updates", "15")
        self.assertIn("900", service.read_text())
        self.assertFalse(self.calls.exists())
        self.schedule("--disable-auto-updates")
        self.assertFalse(service.exists())
