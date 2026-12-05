"""Exercise the real CLI ring and collector without credentials or a server."""

import fcntl
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest


CLI = Path(os.environ["TIX_ARCHIVE_TEST_CLI"]).resolve()
COLLECTOR = Path(__file__).with_name("trace_archive.py")


class ArchiveTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.repo = self.base / "repo"
        self.repo.mkdir()
        self.env = {
            key: value for key, value in os.environ.items()
            if not key.startswith(("TIXOLOGY_", "GIT_"))
        }
        self.env.update(XDG_STATE_HOME=str(self.base / "state"),
                        XDG_CONFIG_HOME=str(self.base / "config"),
                        GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        self.subprocess(["git", "init", "-q"])
        self.archive = self.base / "private"
        self.trace = [str(CLI), "--origin", "https://trace.test", "--project", "sample", "trace"]

    def subprocess(self, args, data=None, ok=True):
        result = subprocess.run(args, cwd=self.repo, env=self.env, input=data,
                                text=True, capture_output=True, timeout=60)
        if ok:
            self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def collect(self, mode="collect", project="sample", ok=True):
        args = [sys.executable, str(COLLECTOR), "--archive", str(self.archive), mode]
        if mode == "collect":
            args.extend(["--once", "--tix", str(CLI), "--origin",
                         "https://trace.test", "--project", project])
        return self.subprocess(args, ok=ok)

    def add_records(self, start, end, final_kind="request"):
        # Accelerate thousands of records by publishing fixtures in the actual
        # on-disk ring format, with stable IDs and the order used by trace export.
        ring, = (self.base / "state/tixology/traces").iterdir()
        names = [p.name for p in ring.glob("*.json")]
        self.assertTrue(all(re.fullmatch(r"\d+-\d+-\d+-[0-9a-f]{32}\.json", n) for n in names))
        now = max(int(n.split("-")[1]) for n in names)
        for index in range(start, end):
            event = {"kind": final_kind if index == end - 1 else "request", "started_ms": now + index,
                     "ticket_id": "test-ticket", "claim_generation": "a" * 64}
            if event["kind"] in ("claim", "completion"):
                event["outcome"] = "accepted"
            data = json.dumps(event)
            path = ring / f"{index:020d}-{now + index:020d}-{len(data):06d}-{index:032x}.json"
            path.write_text(data)
            path.chmod(0o600)
        (ring / ".budget").unlink(missing_ok=True)

    def start_trace(self):
        self.subprocess([*self.trace, "enable"])
        self.subprocess([*self.trace, "record", "prompt", "--host", "claude",
                         "--role", "user"], data="private prompt sentinel\n")

    def report(self):
        result = self.collect("report")
        self.assertNotIn("private prompt sentinel", result.stdout)
        self.assertNotIn("test-ticket", result.stdout)
        return json.loads(result.stdout)

    def test_retains_prompt_and_task_across_real_ring_rotation(self):
        self.start_trace()
        self.add_records(1, 2, "claim")
        self.collect()
        self.add_records(2, 2300)
        self.collect()
        self.add_records(2300, 4600, "completion")
        self.collect()
        self.collect()
        report = self.report()
        self.assertEqual(report["events"], 4600)
        self.assertEqual(report["by_kind"]["prompt"], 1)
        self.assertEqual(report["by_kind"]["request"], 4597)
        self.assertEqual(len(report["task_timelines"]), 1)
        self.assertIsInstance(report["task_timelines"][0]["claim_to_completion_ms"], int)
        self.assertEqual(report["coverage"]["gaps"], {})
        ring = json.loads(self.subprocess([*self.trace, "export"]).stdout)
        self.assertGreater(ring["evicted"], 0)
        self.assertNotIn("prompt", ring["counts"])
        self.assertEqual(self.archive.stat().st_mode & 0o777, 0o700)
        self.assertEqual((self.archive / "evidence.sqlite").stat().st_mode & 0o777, 0o600)
        with sqlite3.connect(self.archive / "evidence.sqlite") as db:
            self.assertEqual(db.execute("SELECT prompt FROM events WHERE kind='prompt'").fetchone(),
                             ("private prompt sentinel\n",))

    def test_resume_detects_overrun_and_refuses_cross_scope(self):
        self.start_trace()
        self.collect()
        self.add_records(1, 4300, "completion")
        self.collect()
        report = self.report()
        self.assertIn("cursor_missing", report["coverage"]["gaps"])
        self.assertIsNone(report["coverage"]["unobserved_events"])
        wrong = self.collect(project="unrelated", ok=False)
        self.assertNotEqual(wrong.returncode, 0)
        self.assertEqual(self.report()["events"], report["events"])

    def test_flags_missing_prompt_and_expires_archive_without_purging_ring(self):
        self.start_trace()
        ring, = (self.base / "state/tixology/traces").iterdir()
        prompt, = ring.glob("*.prompt")
        prompt.unlink()
        self.collect()
        report = self.report()
        self.assertEqual(report["coverage"]["gaps"]["prompt_missing"], 1)
        with sqlite3.connect(self.archive / "evidence.sqlite") as db:
            data = json.loads(db.execute("SELECT data FROM checkpoint").fetchone()[0])
            data["expires_ms"] = 0
            db.execute("UPDATE checkpoint SET data=?", (json.dumps(data),))
        expired = self.collect("report", ok=False)
        self.assertNotEqual(expired.returncode, 0)
        self.assertIn("expired and was purged", expired.stderr)
        self.assertFalse((self.archive / "evidence.sqlite").exists())
        self.assertEqual(json.loads(self.subprocess([*self.trace, "export"]).stdout)["records"], 1)

    def test_archive_rejects_existing_git_root_and_symlink(self):
        self.start_trace()
        self.archive = self.repo
        self.archive.chmod(0o700)
        nested = self.collect(ok=False)
        self.assertNotEqual(nested.returncode, 0)
        self.assertFalse((self.archive / "evidence.sqlite").exists())
        self.archive = self.base / "symlink"
        destination = self.base / "destination"
        destination.mkdir(mode=0o700)
        self.archive.symlink_to(destination)
        self.assertNotEqual(self.collect(ok=False).returncode, 0)
        self.assertFalse((destination / "evidence.sqlite").exists())

    def test_collector_recovers_from_transient_ring_contention(self):
        self.start_trace()
        ring, = (self.base / "state/tixology/traces").iterdir()
        with (ring / ".lock").open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            release = threading.Timer(1.5, fcntl.flock, args=(lock, fcntl.LOCK_UN))
            release.start()
            try:
                self.collect()
            finally:
                release.join()
        self.assertEqual(self.report()["events"], 1)

    def test_failed_batch_leaves_cursor_and_records_at_last_commit(self):
        self.start_trace()
        self.collect()
        self.add_records(1, 4, "completion")
        database = self.archive / "evidence.sqlite"
        with sqlite3.connect(database) as db:
            before, = db.execute("SELECT data FROM checkpoint").fetchone()
            db.execute("""
                CREATE TRIGGER simulate_write_failure BEFORE INSERT ON events
                WHEN NEW.kind = 'completion'
                BEGIN
                    SELECT RAISE(ABORT, 'fixture archive write failed');
                END
            """)
        self.assertNotEqual(self.collect(ok=False).returncode, 0)
        with sqlite3.connect(database) as db:
            self.assertEqual(db.execute("SELECT data FROM checkpoint").fetchone(), (before,))
            self.assertEqual(db.execute("SELECT count(*) FROM events").fetchone(), (1,))
            db.execute("DROP TRIGGER simulate_write_failure")
        self.collect()
        report = self.report()
        self.assertEqual(report["events"], 4)
        self.assertEqual(report["coverage"]["gaps"], {})

    def test_archive_destination_failure_leaves_default_ring_intact(self):
        self.start_trace()
        self.archive.mkdir(mode=0o700)
        (self.archive / "evidence.sqlite").mkdir()
        failed = self.collect(ok=False)
        self.assertNotEqual(failed.returncode, 0)
        ring = json.loads(self.subprocess([*self.trace, "export"]).stdout)
        self.assertEqual(ring["counts"]["prompt"], 1)
        self.archive = self.repo / "forbidden"
        failed = self.collect(ok=False)
        self.assertNotEqual(failed.returncode, 0)
        self.assertFalse(self.archive.exists())


if __name__ == "__main__":
    unittest.main()
