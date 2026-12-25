"""Test the watchdog with private crontab files and a fake launchctl."""

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[1]
SOURCE = REPO / "deploy/hourly-build-check"
sys.path.insert(0, str(SOURCE))
from supervision import VERIFICATION_VERSION


def tix_binary():
    for key in ("TIX_BIN", "TIXOLOGY_TEST_BIN"):
        value = os.environ.get(key)
        if value:
            path = Path(value).resolve()
            if path.is_file():
                return str(path)
            raise FileNotFoundError(f"{key} does not exist: {path}")
    target_root = Path(os.environ.get("CARGO_TARGET_DIR") or (REPO / "target"))
    for profile in ("debug", "release"):
        candidate = target_root / profile / "tix"
        if candidate.is_file():
            return str(candidate.resolve())
    raise FileNotFoundError("tix binary not found; set TIX_BIN or build crates/cli --bin tix")


TIX = tix_binary()

COMMAND = b'/usr/bin/python3 -B "/fixture path/cron-check.py" >>"/fixture path/cron.log" 2>&1'
LEGACY = b" \t12\t* * * *  " + COMMAND + b"\n"
CURRENT = LEGACY.replace(b"12", b"2-59/5", 1)
OTHER = b"# cron-check.py remains a comment\nPATH=/usr/bin\n\n* * * * * /bin/echo cron-check.py\n@daily /bin/echo other\n"


class Watchdog(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.state = Path(directory.name)

    def transform(self, action, data, previous=None):
        source = self.state / "current.cron"
        source.write_bytes(data)
        argv = [TIX, "pool", "hourly", "watchdog-crontab",
                action, COMMAND.decode()]
        if previous is not None:
            backup = self.state / "previous.cron"
            backup.write_bytes(previous)
            argv.extend(["--previous", str(backup)])
        with source.open("rb") as fixture:
            return subprocess.run(argv, stdin=fixture, capture_output=True)

    def assert_transform(self, action, data, expected, previous=None):
        result = self.transform(action, data, previous)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, expected)

    def test_provision_and_restore_absence(self):
        provisioned = OTHER + b"2-59/5 * * * * " + COMMAND + b"\n"
        self.assert_transform("provision", OTHER, provisioned)
        self.assert_transform("provision", provisioned, provisioned)
        self.assert_transform("restore", provisioned, OTHER, OTHER)

    def test_upgrade_preserves_format_and_restore_preserves_later_edits(self):
        original = OTHER + LEGACY + b"# last\n"
        upgraded = OTHER + CURRENT + b"# last\n"
        self.assert_transform("upgrade", original, upgraded)
        self.assert_transform("upgrade", upgraded, upgraded)
        later = b"MAILTO=operator\n"
        self.assert_transform("restore", later + upgraded, later + original, original)
        self.assert_transform("restore", later + original, later + original, original)

    def test_rejects_duplicate_or_changed_scheduler(self):
        for data in (LEGACY + CURRENT, b"@hourly " + COMMAND + b"\n",
                     CURRENT.replace(b"cron.log", b"other.log"), OTHER):
            with self.subTest(data=data):
                result = self.transform("upgrade", data)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b"")
        for action in ("provision", "restore"):
            with self.subTest(action=action):
                result = self.transform(action, LEGACY + CURRENT, OTHER if action == "restore" else None)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b"")

    def test_due_checks_use_non_replacing_kickstart(self):
        launchctl = self.state / "launchctl"
        launchctl.write_text(
            '#!/bin/sh\n'
            '[ "$#" -eq 2 ] && [ "$1" = kickstart ] || exit 70\n'
            'case "$2" in gui/*/org.epiphytic.tixology.hourly-build-check) ;; *) exit 71;; esac\n'
            'printf "%s\\n" "$2" >> "$(dirname "$0")/requests"\n'
            '[ -e "$(dirname "$0")/running" ] || touch "$(dirname "$0")/running"\n'
        )
        launchctl.chmod(0o700)
        result = self.state / "latest-check.json"
        requests = self.state / "requests"
        running = self.state / "running"

        def record(at, state, **fields):
            result.write_text(json.dumps(dict(sampled_at=at, state=state,
                                              verification_version=VERIFICATION_VERSION, **fields)))

        def tick(minute):
            subprocess.run(
                [TIX, "pool", "hourly", "cron-check",
                 "--state", str(self.state),
                 "--now", str(minute * 60),
                 "--launchctl", str(launchctl)],
                check=True,
            )

        record(2 * 60, "productive")
        for minute in range(2, 60, 5):
            tick(minute)
        self.assertFalse(requests.exists())
        tick(62)
        self.assertEqual(len(requests.read_text().splitlines()), 1)
        from hourly_build_supervision import complete_queue
        record(62 * 60, "queue_complete", queue=complete_queue(62 * 60, 0))
        for minute in range(67, 120, 5):
            tick(minute)
        self.assertEqual(len(requests.read_text().splitlines()), 1)

        running.write_text("already running")
        started = running.stat().st_mtime_ns
        for retry_count, delay in enumerate((5, 15, 30, 60), start=1):
            retry_minute = 62 + delay
            record(62 * 60 + 30, "unresolved", retry_after=retry_minute * 60 + 30)
            tick(retry_minute)
            self.assertEqual(len(requests.read_text().splitlines()), retry_count)
            tick(retry_minute + 5)
            self.assertEqual(len(requests.read_text().splitlines()), retry_count + 1)
        self.assertEqual(running.read_text(), "already running")
        self.assertEqual(running.stat().st_mtime_ns, started)


if __name__ == "__main__":
    unittest.main()
