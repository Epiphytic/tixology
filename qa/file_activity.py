"""File activity contract with a fake clock and optional native watcher."""

import json
import resource
import sqlite3
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "integrations/agent-turn/scripts"))
from activity import HostRun, Outbox
from file_activity import Batches, CONTROL, Capture, PathPolicy, interval, request_flush


class Clock:
    now = 1000

    def __call__(self):
        return self.now


class FileActivity(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve() / "repo"
        self.root.mkdir()
        self.env = {**os.environ, "HOME": directory.name, "XDG_CONFIG_HOME": directory.name}
        self.git("init", "-q")
        self.clock = Clock()
        self.policy = PathPolicy(self.root, "git", self.env)
        self.batches = Batches(10, self.policy, self.clock)

    def git(self, *args):
        subprocess.run(["git", "-C", self.root, *args], env=self.env, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def event(self, op, path, **fields):
        self.batches.observe(dict(op=op, path=path, **fields))

    def flush(self):
        return self.batches.flush(int(self.clock.now))

    def test_repository_interval_overrides_global_and_is_validated(self):
        self.assertEqual(interval(self.root, "git", self.env), 10)
        self.git("config", "--global", "tixology.fileBatchSeconds", "20")
        self.assertEqual(interval(self.root, "git", self.env), 20)
        self.git("config", "--local", "tixology.fileBatchSeconds", "3")
        self.assertEqual(interval(self.root, "git", self.env), 3)
        self.git("config", "--local", "tixology.fileBatchSeconds", "0")
        with self.assertRaisesRegex(ValueError, "1 through 300"):
            interval(self.root, "git", self.env)

    def test_partial_native_coverage_remains_visible_in_later_windows(self):
        self.batches.observe({"gap": "unavailable", "persistent": True})
        self.assertEqual(self.flush()[0][1]["reason"], "unavailable")
        self.clock.now += 10
        self.assertEqual(self.flush()[0][1]["reason"], "unavailable")

    def test_fake_timer_coalesces_saves_and_suppresses_empty_batches(self):
        self.assertFalse(self.batches.due())
        self.event("create", "a")
        self.event("modify", "a")
        self.batches.observe({"op": "modify", "path": "a"})
        self.clock.now += 9
        self.assertFalse(self.batches.due())
        self.clock.now += 1
        self.assertTrue(self.batches.due())
        self.assertEqual(self.flush(), [("file_batch", {"changes": [
            {"operation": "create", "path": "a"},
        ]})])
        self.assertEqual(self.flush(), [])

    def test_atomic_save_keeps_destination_and_redacts_private_endpoints(self):
        (self.root / ".gitignore").write_text("*.scratch\n")
        (self.root / "a").touch()
        self.git("add", "a")
        (self.root / "link").symlink_to(self.root.parent)
        self.event("create", "a.scratch")
        self.event("from", "a.scratch", tracker=7)
        self.event("to", "a", tracker=7)
        self.event("modify", "a")
        self.event("rename", "public", destination=".env.private")
        self.event("modify", "link/hidden")
        self.event("modify", "../escape")
        self.event("modify", "target/generated")
        self.event("modify", "ignored.scratch")
        self.assertEqual(self.flush(), [("file_batch", {"changes": [
            {"operation": "rename", "destination": "a"},
            {"operation": "rename", "path": "public"},
        ]})])

    def test_rename_then_delete_retains_the_move_and_removal(self):
        self.event("rename", "source", destination="destination")
        self.event("delete", "destination")
        self.assertEqual(self.flush(), [("file_batch", {"changes": [
            {"operation": "rename", "path": "source", "destination": "destination"},
            {"operation": "delete", "path": "destination"},
        ]})])

    def test_repeated_or_ignored_saves_do_not_starve_visible_paths(self):
        (self.root / ".gitignore").write_text("noise/\n")
        (self.root / "noise").mkdir()
        for i in range(1800):
            self.event("modify", "repeated")
            self.event("modify", f"noise/path-{i}")
        self.event("create", "visible")
        self.assertEqual(self.flush(), [("file_batch", {"changes": [
            {"operation": "modify", "path": "repeated"},
            {"operation": "create", "path": "visible"},
        ]})])

    def test_repeated_creation_and_removal_of_a_temporary_file_does_not_fill_window(self):
        for _ in range(600):
            self.event("create", "temporary")
            self.event("delete", "temporary")
        self.event("modify", "visible")
        self.assertEqual(self.flush(), [("file_batch", {"changes": [
            {"operation": "modify", "path": "visible"},
        ]})])

    def test_nested_git_checkout_is_outside_the_enrolled_scope(self):
        nested = self.root / "nested"
        nested.mkdir()
        subprocess.run(["git", "init", "-q", nested], check=True)
        self.event("modify", "nested/private")
        self.event("modify", "visible")
        self.assertEqual(self.flush(), [("file_batch", {"changes": [
            {"operation": "modify", "path": "visible"},
        ]})])

    def test_directionless_rename_in_an_atomic_save_keeps_the_updated_path(self):
        (self.root / "target.rs").touch()
        self.event("create", "atomic-temp")
        self.event("renamed", "atomic-temp")
        self.event("renamed", "target.rs")
        self.assertEqual(self.flush(), [
            ("file_batch", {"changes": [{"operation": "modify", "path": "target.rs"}]}),
            ("coverage_gap", {"count": 2, "reason": "unavailable", "from": 1000, "to": 1000}),
        ])

    def test_missing_ancestor_cannot_publish_a_stale_watch_path(self):
        detached = self.root / "detached"
        detached.mkdir()
        detached.rename(self.root.parent / "moved")
        self.event("delete", "detached/private-leaf-name")
        self.assertEqual(self.flush(), [
            ("coverage_gap", {"count": 1, "reason": "unavailable", "from": 1000, "to": 1000}),
        ])

    def test_path_spelling_is_preserved(self):
        names = ["Report", "report", "café", "cafe\u0301"]
        for name in names:
            self.event("modify", name)
        self.assertEqual(self.flush(), [("file_batch", {"changes": [
            {"operation": "modify", "path": name} for name in names
        ]})])

    def test_unpaired_notifications_and_overflow_are_gaps(self):
        self.event("from", "a", tracker=1)
        self.event("to", "b", tracker=2)
        self.batches.observe({"gap": "overflow"})
        self.assertCountEqual(self.flush(), [
            ("coverage_gap", {"count": 2, "reason": "unavailable", "from": 1000, "to": 1000}),
            ("coverage_gap", {"count": 1, "reason": "overflow", "from": 1000, "to": 1000}),
        ])

    def test_burst_is_bounded_in_memory_and_wire_bytes(self):
        prefix = "/".join(["é" * 90] * 4)
        (self.root / prefix).mkdir(parents=True)
        for i in range(1200):
            self.event("modify", f"{prefix}/long-{i}")
        events = self.flush()
        batches = [payload for kind, payload in events if kind == "file_batch"]
        count = sum(len(batch["changes"]) for batch in batches)
        self.assertGreater(count, 0)
        self.assertLess(count, 1200)
        self.assertTrue(all(len(batch["changes"]) <= 128 and
                            len(json.dumps(batch)) < 48 * 1024 for batch in batches))
        self.assertEqual(sum(payload["count"] for kind, payload in events
                             if kind == "coverage_gap"), 1200 - count)

    def test_handoff_freezes_old_run_mid_interval(self):
        outbox = Outbox(self.root.parent / "outbox", "a" * 32)
        target = ("https://example.invalid", "b" * 64, "p")
        a = outbox.begin(*target, "a", "c" * 64, "codex", now=self.clock())
        self.event("modify", "old")
        self.clock.now += 4
        self.assertFalse(self.batches.due())
        outbox.record(a, self.flush(), self.clock())
        outbox.end(a, "success", now=self.clock())
        b = outbox.begin(*target, "b", "d" * 64, "codex", now=self.clock())
        self.batches = Batches(10, self.policy, self.clock)
        self.event("modify", "new")
        outbox.record(b, self.flush(), self.clock())
        self.assertEqual(paths(outbox, a), ["old"])
        self.assertEqual(paths(outbox, b), ["new"])


    def helper(self, records):
        binary = self.root.parent / "watcher"
        lines = "".join(f"        print({record!r}, flush=True)\n" for record in records)
        binary.write_text(f"#!{sys.executable}\n"
                          "import sys\n"
                          "print('{\"ready\":true}', flush=True)\n"
                          "for i, _ in enumerate(sys.stdin):\n"
                          "    if i == 0:\n" + lines +
                          "    else:\n"
                          "        print('{\"flushed\":true}', flush=True)\n")
        binary.chmod(0o700)
        return binary

    def run_file_capture(self, binary, outbox, task):
        env = self.env.copy()
        run = outbox.begin("https://example.invalid", "b" * 64, "p", task, "c" * 64, "codex")
        capture = Capture(binary, self.root, env, outbox, run)
        capture.thread.start()
        self.addCleanup(capture.close)
        return run, env[CONTROL]

    def test_watcher_is_outside_the_host_signal_group(self):
        helper = self.helper(['{"flushed":true}'])
        outbox = Outbox(self.root.parent / "outbox", "a" * 32)
        run = outbox.begin("https://example.invalid", "b" * 64, "p", "a", "c" * 64, "codex")
        capture = Capture(helper, self.root, self.env.copy(), outbox, run)
        self.addCleanup(capture.close)
        self.assertEqual(os.getpgid(capture.process.pid), capture.process.pid)

    def test_control_fence_splits_frames_in_the_same_pipe_read(self):
        helper = self.helper(['{"op":"create","path":"before"}', '{"flushed":true}',
                              '{"op":"create","path":"after"}'])
        outbox = Outbox(self.root.parent / "outbox", "a" * 32)
        run, control = self.run_file_capture(helper, outbox, "a")
        self.assertTrue(request_flush(control, time.monotonic() + 2))
        self.assertEqual(paths(outbox, run), ["before"])
        self.assertTrue(request_flush(control, time.monotonic() + 2))
        self.assertEqual(paths(outbox, run), ["before", "after"])

    def test_restart_and_overlapping_runs_emit_gaps(self):
        helper = self.helper(['{"op":"modify","path":"shared"}', '{"flushed":true}'])
        outbox = Outbox(self.root.parent / "outbox", "a" * 32)
        outbox.begin("https://example.invalid", "b" * 64, "p", "old", "c" * 64, "codex")
        a, cut_a = self.run_file_capture(helper, outbox, "a")
        b, cut_b = self.run_file_capture(helper, outbox, "b")
        for run, control in [(a, cut_a), (b, cut_b)]:
            self.assertTrue(request_flush(control, time.monotonic() + 2))
            self.assertEqual(paths(outbox, run), [])
            self.assertIn("unattributed", gap_reasons(outbox, run))
        self.assertIn("restarted", gap_reasons(outbox, a))

    def test_temporary_outbox_contention_retries_the_same_cut(self):
        helper = self.helper(['{"op":"modify","path":"retained"}', '{"flushed":true}'])
        outbox = Outbox(self.root.parent / "outbox", "a" * 32)
        run, control = self.run_file_capture(helper, outbox, "a")
        with patch.object(outbox, "record", side_effect=sqlite3.OperationalError("busy")):
            self.assertIsNone(request_flush(control, time.monotonic() + 2))
        self.assertTrue(request_flush(control, time.monotonic() + 2))
        self.assertEqual(paths(outbox, run), ["retained"])

    def test_handoff_waits_for_final_file_activity_to_reach_the_outbox(self):
        helper = self.helper(['{"op":"modify","path":"final"}', '{"flushed":true}'])
        target = ("https://example.invalid", "b" * 64, "p")
        for failed_writes in (1, 2):
            with self.subTest(failed_writes=failed_writes):
                outbox = Outbox(self.root.parent / f"outbox-{failed_writes}", "a" * 32)
                run = outbox.begin(*target, "a", "c" * 64, "codex")
                host = HostRun(outbox, helper, target, self.env.copy(), run)
                host.files = Capture(helper, self.root, host.env, outbox, run)
                writes = iter([sqlite3.OperationalError("busy")] * failed_writes)
                record = outbox.record

                def attempt(*args):
                    failure = next(writes, None)
                    if failure is not None:
                        raise failure
                    return record(*args)

                with patch.object(outbox, "record", side_effect=attempt), \
                     patch("activity.send_action", return_value=("accepted", None)):
                    host.files.thread.start()
                    self.assertIs(host.finish(0), failed_writes == 1)
                self.assertEqual(paths(outbox, run), ["final"] if failed_writes == 1 else [])

    def test_collector_failure_cannot_be_reported_as_enqueued(self):
        helper = self.helper(['{"flushed":true}'])
        target = ("https://example.invalid", "b" * 64, "p")
        outbox = Outbox(self.root.parent / "outbox", "a" * 32)
        run = outbox.begin(*target, "a", "c" * 64, "codex")
        host = HostRun(outbox, helper, target, self.env.copy(), run)
        host.files = Capture(helper, self.root, host.env, outbox, run)
        with patch("file_activity.select.select", side_effect=OSError("collector failed")), \
             patch("threading.excepthook") as failed, \
             patch("activity.send_action", return_value=("accepted", None)):
            host.files.thread.start()
            host.files.thread.join(2)
            failed.assert_called_once()
            self.assertFalse(host.finish(0))

    def test_capacity_overflow_does_not_acknowledge_final_observations(self):
        helper = self.helper(['{"op":"modify","path":"final"}', '{"flushed":true}'])
        target = ("https://example.invalid", "b" * 64, "p")
        outbox = Outbox(self.root.parent / "outbox", "a" * 32)
        run = outbox.begin(*target, "a", "c" * 64, "codex")
        host = HostRun(outbox, helper, target, self.env.copy(), run)
        host.files = Capture(helper, self.root, host.env, outbox, run)
        with patch.object(outbox, "make_room", return_value=False), \
             patch("activity.send_action", return_value=("accepted", None)):
            self.assertFalse(host.finish(0))
        with outbox.database() as db:
            self.assertEqual(db.execute("SELECT count FROM overflow").fetchall(), [(1,)])

    def test_unconfirmed_native_fence_retains_observations_and_marks_gap(self):
        helper = self.helper(['{"op":"modify","path":"sample"}', '{"gap":"unavailable"}',
                              '{"flushed":true,"fenced":false}'])
        outbox = Outbox(self.root.parent / "outbox", "a" * 32)
        run, control = self.run_file_capture(helper, outbox, "a")
        self.assertIs(request_flush(control, time.monotonic() + 2), False)
        self.assertEqual(paths(outbox, run), ["sample"])
        self.assertEqual(gap_reasons(outbox, run), ["unavailable"])

    def test_watcher_process_restarts_under_its_original_run(self):
        binary = self.root.parent / "watcher"
        binary.write_text(
            f"#!{sys.executable}\n"
            "import json, pathlib, sys\n"
            "flag = pathlib.Path('../initialized')\n"
            "print(json.dumps({'ready': True}), flush=True)\n"
            "if not flag.exists():\n"
            "    flag.touch()\n"
            "    sys.exit()\n"
            "for _ in sys.stdin:\n"
            "    print(json.dumps({'op': 'modify', 'path': 'recovered'}), flush=True)\n"
            "    print(json.dumps({'flushed': True}), flush=True)\n"
        )
        binary.chmod(0o700)
        outbox = Outbox(self.root.parent / "outbox", "a" * 32)
        with patch.object(sys.modules["file_activity"], "RESTART_SECONDS", 0.05, create=True):
            run, control = self.run_file_capture(binary, outbox, "a")
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                if request_flush(control, deadline):
                    break
                time.sleep(0.025)
            self.assertIn("recovered", paths(outbox, run))
            self.assertIn("restarted", gap_reasons(outbox, run))

    @unittest.skipUnless(os.environ.get("TIXOLOGY_FILE_TEST_BINARY"), "requires a real native watcher CLI")
    def test_native_notifications_reach_outbox_before_fence(self):
        outbox = Outbox(self.root.parent / "outbox", "a" * 32)
        run, control = self.run_file_capture(os.environ["TIXOLOGY_FILE_TEST_BINARY"], outbox, "a")
        (self.root / "visible").write_text("fixture")
        (self.root / ".env.secret").write_text("fixture")
        self.assertTrue(request_flush(control, time.monotonic() + 2))
        self.assertEqual(paths(outbox, run), ["visible"])
        self.assertNotIn("unavailable", gap_reasons(outbox, run))


def payloads(outbox, run, kind):
    with outbox.database() as db:
        rows = db.execute("SELECT body FROM queue WHERE run = ? AND kind = ?", (run, kind))
        return [event["payload"] for (row,) in rows for event in json.loads(row)["events"]]


def paths(outbox, run):
    return [change["path"] for batch in payloads(outbox, run, "file_batch")
            for change in batch["changes"] if "path" in change]


def gap_reasons(outbox, run):
    return [gap["reason"] for gap in payloads(outbox, run, "coverage_gap")]


def profile(binary):
    """Measure local capture and durable enqueue without network or credentials."""
    for count in (0, 50, 2000):
        with tempfile.TemporaryDirectory(prefix="tix-file-profile-") as temporary:
            root = Path(temporary).resolve()
            repo = root / "checkout"
            repo.mkdir()
            subprocess.run(["git", "init", "-q", repo], check=True)
            (repo / "ignored").mkdir()
            (repo / ".gitignore").write_text("ignored/\n")
            outbox = Outbox(root / "outbox", "a" * 32)
            run = outbox.begin("https://example.invalid", "b" * 64, "p", "task", "c" * 64, "codex")
            env = os.environ.copy()
            resources = resource.getrusage(resource.RUSAGE_CHILDREN)
            start = time.perf_counter()
            capture = Capture(binary, repo, env, outbox, run)
            capture.thread.start()
            try:
                if count:
                    for i in range(count):
                        directory = repo / "ignored" if count > 50 and i % 2 else repo
                        (directory / f"path-{i}").write_text("test")
                else:
                    time.sleep(2)
                written = time.perf_counter()
                fenced = request_flush(env[CONTROL], time.monotonic() + 2)
                cut = time.perf_counter()
            finally:
                capture.close()
            usage = resource.getrusage(resource.RUSAGE_CHILDREN)
            events = payloads(outbox, run, "file_batch")
            gaps = payloads(outbox, run, "coverage_gap")
            print(f"files={count} elapsed_ms={(cut-start)*1000:.1f} fence_ms={(cut-written)*1000:.1f} "
                  f"fence_ack={fenced} child_cpu_ms="
                  f"{(usage.ru_utime+usage.ru_stime-resources.ru_utime-resources.ru_stime)*1000:.1f} "
                  f"child_peak_rss={usage.ru_maxrss} sqlite_bytes={outbox.path.stat().st_size} "
                  f"batch_events={len(events)} changes={sum(len(e['changes']) for e in events)} "
                  f"coverage_gaps={[(g['reason'], g['count']) for g in gaps]}")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--profile"]:
        profile(str(Path(sys.argv[2]).resolve()))
    else:
        unittest.main()
