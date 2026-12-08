"""Real Git fixtures for enrolled command and ref observations."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import resource
import sqlite3
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "integrations/agent-turn/scripts"))
import activity


class GitActivity(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "TIXOLOGY_"))}
        self.env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                        GIT_AUTHOR_NAME="Fixture", GIT_AUTHOR_EMAIL="author@example.invalid",
                        GIT_COMMITTER_NAME="Fixture", GIT_COMMITTER_EMAIL="committer@example.invalid",
                        GIT_AUTHOR_DATE="2001-01-01T00:00:00+00:00",
                        GIT_COMMITTER_DATE="2002-01-01T00:00:00+00:00")
        self.raw = shutil.which("git")
        self.git("init", "-q", "-b", "main")
        self.git("commit", "--allow-empty", "-qm", "baseline")
        self.base = self.git("rev-parse", "HEAD")
        self.state = self.root / "state" / "tixology" / "action-outbox"
        self.env["XDG_STATE_HOME"] = str(self.root / "state")

    def git(self, *args, cwd=None, env=None, status=0):
        command = self.raw if env is None else "git"
        output = subprocess.run([command, *args], cwd=cwd or self.repo, env=env or self.env,
                                capture_output=True, text=True)
        self.assertEqual(output.returncode, status, output.stderr)
        return output.stdout.strip()

    @contextmanager
    def capture(self, cwd=None):
        from git_activity_capture import Capture
        cwd = cwd or self.repo
        env = self.env.copy()
        outbox = activity.Outbox(self.state, activity.enroll(cwd))
        run = outbox.begin("https://example.invalid", "a" * 64, "p", "ticket", "b" * 64, "codex")
        env.update({activity.RUN: run, activity.WORKTREE: outbox.worktree})
        capture = Capture(cwd, env, outbox, run)
        try:
            yield capture, env, outbox, run
        finally:
            capture.close()

    def events(self, outbox, run, kind):
        with outbox.database() as db:
            return [
                event
                for (body,) in db.execute(
                    "SELECT body FROM queue WHERE run = ? AND kind = ? ORDER BY sequence", (run, kind)
                )
                for event in json.loads(body)["events"]
            ]

    def test_failed_terminal_git_enqueue_blocks_handoff(self):
        from git_activity_capture import Capture
        target = ("https://example.invalid", "a" * 64, "p")
        outbox = activity.Outbox(self.state, activity.enroll(self.repo))
        run = outbox.begin(*target, "ticket", "b" * 64, "codex")
        env = self.env.copy()
        host = activity.HostRun(outbox, self.raw, target, env, run)
        host.capture = Capture(self.repo, env, outbox, run)
        self.git("commit", "--allow-empty", "-qm", "final")
        with patch.object(outbox, "record", side_effect=sqlite3.OperationalError("busy")), \
             patch("activity.send_action", return_value=("accepted", None)):
            self.assertFalse(host.finish(0))

    def test_wrapper_preserves_custom_hooks_and_reports_a_read_and_failure(self):
        hooks = self.root / "custom-hooks"
        hooks.mkdir()
        marker = self.root / "observed"
        hook = hooks / "post-commit"
        hook.write_text('#!/bin/sh\nprintf ran >> "$TIX_FIXTURE_MARKER"\n')
        hook.chmod(0o700)
        self.env["TIX_FIXTURE_MARKER"] = str(marker)
        self.git("config", "core.hooksPath", str(hooks))
        with self.capture() as (_, env, outbox, run):
            self.git("-C", str(self.repo), "status", "--porcelain", cwd=self.root, env=env)
            self.git("show", "PRIVATE_ARGUMENT_NEVER_PERSISTED", env=env, status=128)
            self.git("commit", "--allow-empty", "-qm", "PRIVATE_MESSAGE", env=env)
            self.git("status", "--porcelain")  # External read.
            commands = self.events(outbox, run, "git_command")
        self.assertEqual(marker.read_text(), "ran")
        self.assertEqual(self.git("config", "core.hooksPath"), str(hooks))
        self.assertEqual([(e["payload"]["operation"], e["payload"]["outcome"]) for e in commands],
                         [("status", "success"), ("show", "failure"), ("commit", "success")])
        self.assertEqual(commands[0]["payload"]["head"], self.base)
        self.assertEqual(commands[0]["payload"]["ref"], "refs/heads/main")
        self.assertTrue(all(set(e["payload"]) <= {"operation", "outcome", "head", "ref", "elapsed_ms"}
                            for e in commands))
        self.assertNotIn("PRIVATE_", outbox.path.read_bytes().decode(errors="ignore"))

    def test_external_changes_preserve_ref_head_and_commit_dates(self):
        with self.capture() as (capture, _, outbox, run):
            self.git("commit", "--allow-empty", "-qm", "first")
            first = self.git("rev-parse", "HEAD")
            capture.sample()
            self.git("commit", "--amend", "--allow-empty", "-qm", "amended")
            amended = self.git("rev-parse", "HEAD")
            capture.sample()
            self.git("reset", "--hard", self.base)
            capture.sample()
            self.git("branch", "other")
            self.git("checkout", "-q", "other")
            capture.sample()
            self.git("checkout", "--detach", "-q", self.base)
            capture.sample()
            self.git("branch", "-D", "other")
            capture.sample()
            refs = [e["payload"] for e in self.events(outbox, run, "git_ref_update")]
        main = [e for e in refs if e["ref"] == "refs/heads/main"]
        self.assertEqual([(e["old"], e["new"]) for e in main],
                         [(self.base, first), (first, amended), (amended, self.base)])
        self.assertEqual((main[0]["author_time"], main[0]["commit_time"]), (978307200, 1009843200))
        heads = [e for e in refs if e["ref"] == "HEAD"]
        self.assertEqual(heads[-2]["new_target"], "refs/heads/other")
        self.assertEqual(heads[-2]["old"], heads[-2]["new"])
        self.assertEqual(heads[-2]["scope"], "worktree")
        self.assertEqual(heads[-1]["old_target"], "refs/heads/other")
        self.assertIsNone(heads[-1].get("new_target"))
        self.assertEqual([e["new"] for e in refs if e["ref"] == "refs/heads/other"], [self.base, None])

    def test_linked_observers_hide_shared_names_during_overlap_and_keep_heads_local(self):
        linked = self.root / "linked"
        self.git("worktree", "add", "--detach", "-q", str(linked))
        with self.capture() as (first, _, first_outbox, first_run), \
                self.capture(linked) as (second, _, second_outbox, second_run):
            self.git("checkout", "-qb", "private-to-first-run")
            self.git("commit", "--allow-empty", "-qm", "parallel-linked", cwd=linked)
            second.sample()
            first.sample()
            one = [e["payload"] for e in self.events(first_outbox, first_run, "git_ref_update")]
            two = [e["payload"] for e in self.events(second_outbox, second_run, "git_ref_update")]
            gaps = self.events(first_outbox, first_run, "coverage_gap")
        self.assertEqual([e["ref"] for e in one], ["HEAD"])
        self.assertEqual([e["ref"] for e in two], ["HEAD"])
        self.assertNotIn(b"private-to-first-run", second_outbox.path.read_bytes())
        self.assertEqual([e["payload"]["reason"] for e in gaps], ["unattributed"])

    def test_parent_cannot_claim_head_changes_during_a_transient_nested_run(self):
        with self.capture() as (parent, _, outbox, run):
            with self.capture():
                self.git("commit", "--allow-empty", "-qm", "nested")
            parent.sample()
            self.assertEqual(self.events(outbox, run, "git_ref_update"), [])
            self.assertEqual([e["payload"]["reason"] for e in
                              self.events(outbox, run, "coverage_gap")], ["unattributed"])

    def test_sampler_reports_a_lost_interval_after_outbox_write_contention(self):
        with self.capture() as (capture, _, outbox, run):
            with outbox.database() as db:
                db.execute("BEGIN IMMEDIATE")
                self.git("branch", "ref-during-writer-contention")
                capture.sample()
            capture.sample()
            self.assertEqual(self.events(outbox, run, "git_ref_update"), [])
            self.assertEqual([e["payload"]["reason"] for e in
                              self.events(outbox, run, "coverage_gap")], ["unavailable"])

    def test_sampler_closes_the_observation_gap_when_the_checkout_returns(self):
        with self.capture() as (capture, _, outbox, run):
            moved = self.root / "moved"
            now = int(time.time())
            self.repo.rename(moved)
            try:
                for offset in (1, 5):
                    with patch("git_activity_capture.time.time", return_value=now + offset):
                        capture.sample()
            finally:
                moved.rename(self.repo)
            with patch("git_activity_capture.time.time", return_value=now + 8):
                capture.sample()
            gaps = [e["payload"] for e in self.events(outbox, run, "coverage_gap")]
            self.assertEqual([(g["reason"], g["from"], g["to"]) for g in gaps],
                             [("unavailable", now + 1, now + 1),
                              ("unavailable", now + 1, now + 8)])

    def test_other_checkout_and_late_processes_cannot_report_as_this_run(self):
        linked = self.root / "linked"
        self.git("worktree", "add", "--detach", "-q", str(linked))
        with self.capture() as (_, env, outbox, run):
            self.git("-C", str(linked), "status", env=env)
            outbox.end(run, "success")
            self.git("status", env=env)
            self.assertEqual(self.events(outbox, run, "git_command"), [])

    def test_unavailable_outbox_leaves_git_output_and_status_intact(self):
        with self.capture() as (_, env, outbox, run):
            outbox.path.unlink()
            out = self.git("rev-parse", "HEAD", env=env)
            self.assertEqual(out, self.base)
            self.git("show", "does-not-exist", env=env, status=128)
            self.assertFalse(outbox.path.exists())

    def test_one_sample_batches_shared_refs_and_checks_all_receipts(self):
        with self.capture() as (capture, _, outbox, run):
            self.git("branch", "one")
            self.git("branch", "two")
            capture.sample()
            ref_batches = []

            def deliver(_, body):
                events = body.get("events", [])
                if events and events[0]["type"] == "git_ref_update":
                    ref_batches.append(events)
                    receipts = [{"event_id": event["event_id"], "cursor": "a" * 32}
                                for event in events]
                    self.assertTrue(activity.receipt_matches({"receipts": receipts}, body))
                    self.assertFalse(activity.receipt_matches({"receipts": receipts[:1]}, body))
                return "accepted", None

            self.assertTrue(outbox.flush("https://example.invalid", "a" * 64, "p", deliver, run=run))
            self.assertEqual([[event["payload"]["ref"] for event in batch] for batch in ref_batches],
                             [["refs/heads/one", "refs/heads/two"]])

    def test_excluded_head_name_does_not_hide_other_repository_refs(self):
        with self.capture() as (capture, _, outbox, run):
            self.git("checkout", "-qb", "name@example.invalid")
            self.git("branch", "public")
            capture.sample()
            self.assertEqual([event["payload"]["ref"] for event in
                              self.events(outbox, run, "git_ref_update")],
                             ["refs/heads/public"])
            self.assertTrue(self.events(outbox, run, "coverage_gap"))
            self.assertNotIn(b"name@example.invalid", outbox.path.read_bytes())

    def test_new_private_ref_produces_a_gap_without_persisting_its_name(self):
        with self.capture() as (capture, _, outbox, run):
            self.git("branch", "first@example.invalid")
            capture.sample()
            self.git("branch", "-m", "first@example.invalid", "second@example.invalid")
            capture.sample()
            gaps = self.events(outbox, run, "coverage_gap")
            self.assertEqual([event["payload"]["reason"] for event in gaps], ["excluded", "excluded"])
            self.assertNotIn(b"@example.invalid", outbox.path.read_bytes())

    def test_failed_collector_import_preserves_git_status_and_stderr(self):
        from git_activity_capture import __file__ as collector

        copy = self.root / "observer.py"
        shutil.copyfile(collector, copy)
        (self.root / "activity.py").write_text("def broken(\n")
        command = [self.raw, "show", "--", "absent"]
        plain = subprocess.run(command, cwd=self.repo, env=self.env, capture_output=True)
        wrapped = subprocess.run([sys.executable, copy, *command], cwd=self.repo, env=self.env,
                                 capture_output=True)
        self.assertEqual((wrapped.returncode, wrapped.stdout, wrapped.stderr),
                         (plain.returncode, plain.stdout, plain.stderr))


def profile():
    fixture = GitActivity()
    fixture.setUp()
    try:
        with fixture.capture() as (capture, env, outbox, _):
            for label, git_env in (("plain", None), ("enrolled", env)):
                durations = []
                for _ in range(100):
                    start = time.perf_counter()
                    fixture.git("status", "--porcelain", env=git_env)
                    durations.append(round((time.perf_counter() - start) * 1000, 2))
                durations.sort()
                print(f"{label} status (100): p50={durations[49]} ms, p95={durations[94]} ms")
            for refs in (1, 1_001, 4_096, 4_097):
                updates = "".join(f"update refs/tags/profile-{i:04} {fixture.base}\n"
                                  for i in range(1, refs))
                subprocess.run([fixture.raw, "update-ref", "--stdin"], cwd=fixture.repo,
                               env=fixture.env, input=updates, text=True, check=True)
                start = time.perf_counter()
                capture.sample()
                elapsed = (time.perf_counter() - start) * 1000
                print(f"sample ({refs} refs): {elapsed:.2f} ms, outbox={outbox.path.stat().st_size} B")
            def cpu():
                own = resource.getrusage(resource.RUSAGE_SELF)
                children = resource.getrusage(resource.RUSAGE_CHILDREN)
                return own.ru_utime + own.ru_stime + children.ru_utime + children.ru_stime

            start = cpu()
            capture.thread.start()
            time.sleep(5)
            capture.stopped.set()
            capture.thread.join()
            print(f"idle at 4097 refs (5 s): CPU={(cpu() - start) * 1000:.2f} ms")
    finally:
        fixture.doCleanups()


def emit():
    """Give the shared HTTP test real collector envelopes without credentials."""
    fixture = GitActivity()
    fixture.setUp()
    try:
        with fixture.capture() as (capture, env, outbox, run):
            fixture.git("checkout", "-qb", "second", env=env)
            fixture.git("status", "--porcelain", env=env)
            fixture.git("show", "private-invalid-revision", env=env, status=128)
            capture.sample()
            with outbox.database() as db:
                batches = [json.loads(body)["events"] for (body,) in db.execute("""
                    SELECT body FROM queue WHERE run = ? AND kind IN ('git_ref_update', 'git_command')
                    ORDER BY sequence
                """, (run,))]
            print(json.dumps(batches))
    finally:
        fixture.doCleanups()


if __name__ == "__main__":
    if sys.argv[1:] == ["--profile"]:
        profile()
    elif sys.argv[1:] == ["--emit"]:
        emit()
    else:
        unittest.main()
