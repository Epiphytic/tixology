"""Acceptance tests for the host-side action outbox and Git enrollment."""

import argparse
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "integrations/agent-turn/scripts"))
import activity
from activity import Outbox, enroll, flush_bound, resolve, send_action
from file_activity import Batches, PathPolicy


class HostActivity(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.git(self.repo, "init", "-q")
        self.git(self.repo, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "--allow-empty", "-qm", "baseline")
        self.first = self.root / "first"
        self.second = self.root / "second"
        self.git(self.repo, "worktree", "add", "--detach", "-q", self.first)
        self.git(self.repo, "worktree", "add", "--detach", "-q", self.second)
        self.state = self.root / "state" / "tixology" / "action-outbox"
        self.signer = "a" * 64
        self.origin = "https://example.invalid"
        self.generation = "b" * 64

    def git(self, worktree, *args):
        return subprocess.check_output(["git", "-C", worktree, *args], text=True).strip()

    def start(self, outbox, generation=None, time=1000):
        return outbox.begin(self.origin, self.signer, "p", "ticket", generation or self.generation,
                            "codex", now=time)

    def test_parallel_worktrees_move_and_path_reuse(self):
        def begin(path):
            outbox = Outbox(self.state, enroll(path))
            return outbox, self.start(outbox)

        with ThreadPoolExecutor(max_workers=2) as workers:
            (first_outbox, first_run), (second_outbox, second_run) = workers.map(begin, (self.first, self.second))
        first, second = first_outbox.worktree, second_outbox.worktree
        self.assertNotEqual(first, second)
        self.assertIsNone(first_outbox.timeline(second_run))
        self.assertIsNone(second_outbox.timeline(first_run))
        moved = self.root / "moved"
        self.git(self.repo, "worktree", "move", self.first, moved)
        self.assertEqual(enroll(moved), first)
        self.assertEqual(resolve(self.repo, first), moved)
        self.git(self.repo, "worktree", "remove", moved)
        self.assertIsNone(resolve(self.repo, first))
        historical = self.read_local_status(first)["runs"]
        self.assertEqual([row["run_id"] for row in historical], [first_run])
        self.git(self.repo, "worktree", "add", "--detach", "-q", moved)
        self.assertNotEqual(enroll(moved), first)

    def test_ambient_git_directory_cannot_redirect_a_worktree_binding(self):
        expected = enroll(self.first)
        other_git = self.git(self.second, "rev-parse", "--absolute-git-dir")
        with patch.dict(os.environ, GIT_DIR=other_git, GIT_WORK_TREE=str(self.second)):
            self.assertEqual(enroll(self.first), expected)

    def test_copied_checkout_gets_its_own_worktree_id(self):
        original = enroll(self.repo)
        copied = self.root / "copied"
        shutil.copytree(self.repo, copied)
        self.assertNotEqual(enroll(copied), original)
        self.assertEqual(enroll(self.repo), original)

    def test_enrollment_rejects_symlink_marker(self):
        private = self.root / "private"
        private.write_text("a" * 32)
        (self.repo / ".git" / "tixology-activity-worktree").symlink_to(private)
        with self.assertRaises(OSError):
            enroll(self.repo)
        self.assertEqual(private.read_text(), "a" * 32)

    def test_crash_and_restart_keep_last_seen_and_unknown_exit(self):
        worktree = enroll(self.first)
        process = subprocess.Popen(
            [sys.executable, "-c",
             "import sys,time; from activity import Outbox; "
             "run=Outbox(sys.argv[1],sys.argv[2]).begin(sys.argv[3],sys.argv[4],'p','ticket',sys.argv[5],'codex',now=1000); "
             "print(run,flush=True); time.sleep(60)",
             self.state, worktree, self.origin, self.signer, self.generation],
            env={**os.environ, "PYTHONPATH": sys.path[0]}, stdout=subprocess.PIPE, text=True,
        )
        with process.stdout:
            try:
                crashed = process.stdout.readline().strip()
                self.assertRegex(crashed, r"^[a-f0-9]{32}$")
            finally:
                process.kill()
                process.wait()
        outbox = Outbox(self.state, worktree)
        resumed = self.start(outbox, time=1001)
        outbox.end(resumed, "success", now=1002)
        self.assertEqual(outbox.timeline(crashed), {"last_seen": 1000, "outcome": "unknown"})
        reported = {row["run_id"]: row for row in self.read_local_status()["runs"]}
        self.assertEqual(reported[crashed]["outcome"], "unknown")
        self.assertEqual(reported[crashed]["last_seen"], 1000)
        self.assertEqual(outbox.timeline(resumed), {"last_seen": 1002, "outcome": "success"})
        self.assertEqual(self.state.stat().st_mode & 0o777, 0o700)
        self.assertEqual(outbox.path.stat().st_mode & 0o777, 0o600)
        with sqlite3.connect(outbox.path) as database:
            self.assertNotIn(str(self.first), "\n".join(database.iterdump()))

    def test_offline_then_stale_retry_keeps_original_generation(self):
        outbox = Outbox(self.state, enroll(self.first))
        run = self.start(outbox)
        accepted = {}
        sent = []

        def server(route, body):
            sent.append((route, body))
            if route.endswith("/runs"):
                return "accepted", None
            event = body["events"][0]
            if event["type"] == "run_start":
                accepted[event["event_id"]] = event
                return "pending", "transport_unavailable"
            self.fail("only registration and start should be sent")

        self.assertFalse(outbox.flush(self.origin, self.signer, "p", server))
        outbox.end(run, "success", now=1001)
        outbox = Outbox(self.state, outbox.worktree)

        def reassigned_server(route, body):
            self.assertEqual(body["run_id"], run)
            event = body["events"][0]
            if event["event_id"] in accepted:
                self.assertEqual(event, accepted[event["event_id"]])
                return "accepted", None
            return "undelivered", "action_stale_claim"

        self.assertTrue(outbox.flush(self.origin, "d" * 64, "p", reassigned_server))
        self.assertTrue(outbox.flush(self.origin, self.signer, "p", reassigned_server))
        self.assertEqual(outbox.deliveries(run),
                         [("registration", "accepted", None), ("run_start", "accepted", None),
                          ("run_end", "undelivered", "action_stale_claim")])
        self.assertEqual(sent[0][1]["generation"], self.generation)
        self.assertEqual(outbox.timeline(run), {"last_seen": 1001, "outcome": "success"})

    def test_completion_flush_cannot_use_a_different_signing_session(self):
        outbox = Outbox(self.state, enroll(self.first))
        run = self.start(outbox)
        binary = self.root / "tix"
        binary.write_text(f"#!{sys.executable}\nprint('d' * 64)\n")
        binary.chmod(0o700)
        env = {"TIXOLOGY_ACTIVITY_RUN": run,
               "TIXOLOGY_ACTIVITY_WORKTREE": outbox.worktree,
               "TIXOLOGY_SESSION_SOCKET": "fixture", "TIXOLOGY_SESSION_CAPABILITY": "fixture"}
        with patch("activity.state_directory", return_value=self.state):
            with patch("activity.send_action", return_value=("undelivered", "action_reporter_mismatch")) as send:
                flush_bound(binary, env, deadline=time.monotonic() + 1)
        self.assertEqual(send.call_count, 0)
        self.assertEqual(outbox.deliveries(run)[0], ("registration", "pending", None))

    def test_exit_survives_a_brief_sqlite_write_lock(self):
        outbox = Outbox(self.state, enroll(self.first))
        run = self.start(outbox)
        locked = threading.Event()

        def hold_lock():
            with closing(sqlite3.connect(outbox.path)) as connection, connection:
                connection.execute("BEGIN IMMEDIATE")
                locked.set()
                time.sleep(1)

        with ThreadPoolExecutor(max_workers=1) as worker:
            holder = worker.submit(hold_lock)
            self.assertTrue(locked.wait(3))
            outbox.end(run, "success", now=1001)
            holder.result()
        self.assertEqual(outbox.timeline(run), {"last_seen": 1001, "outcome": "success"})

    def test_accepted_history_releases_space_for_new_runs(self):
        outbox = Outbox(self.state, enroll(self.first))
        with patch("activity.MAX_DB_BYTES", 192 * 1024):
            for _ in range(300):
                run = self.start(outbox)
                self.assertIsNotNone(run)
                outbox.end(run, "success", now=1001)
                self.assertTrue(outbox.flush(self.origin, self.signer, "p",
                                             lambda *_: ("accepted", None), run=run))
            self.assertLessEqual(outbox.path.stat().st_size, 192 * 1024)

    def test_rejected_registration_fences_events_observed_later(self):
        outbox = Outbox(self.state, enroll(self.first))
        run = self.start(outbox)

        def reject(route, _body):
            self.assertTrue(route.endswith("/runs"))
            return "undelivered", "action_stale_claim"

        self.assertTrue(outbox.flush(self.origin, self.signer, "p", reject))
        outbox.end(run, "failure", now=1001)
        self.assertTrue(outbox.flush(self.origin, self.signer, "p", reject))
        self.assertEqual(outbox.deliveries(run)[-1], ("run_end", "undelivered", "action_stale_claim"))

    def read_local_status(self, *arguments):
        return json.loads(subprocess.check_output(
            [sys.executable, activity.__file__, *arguments], cwd=self.repo if arguments else self.first,
            env={**os.environ, "XDG_STATE_HOME": str(self.root / "state")},
            text=True, timeout=5,
        ))

    def test_capacity_coalesces_overflow_without_rebinding(self):
        outbox = Outbox(self.state, enroll(self.first))
        with patch("activity.MAX_DB_BYTES", 192 * 1024):
            for _ in range(1000):
                if self.start(outbox) is None:
                    break
            else:
                self.fail("outbox did not enforce its configured limit")
            self.assertIsNone(self.start(outbox, time=1100))
            self.assertIsNone(self.start(outbox, time=1200))
            self.assertLessEqual(outbox.path.stat().st_size, 192 * 1024)
            self.assertEqual(self.read_local_status(outbox.worktree)["coverage_gaps"], [{
                "project": "p", "task": "ticket", "generation": self.generation,
                "count": 3, "from": 1000, "to": 1200,
            }])
            now = 1000 + 7 * 86_400 + 1
            next_claim = self.start(outbox, generation="f" * 64, time=now)
            original_claim = self.start(outbox, time=now)
            self.assertNotIn("coverage_gap", [kind for kind, _, _ in outbox.deliveries(next_claim)])
            observed = []
            def send(_route, body):
                observed.extend(body.get("events", []))
                return "accepted", None
            self.assertTrue(outbox.flush(self.origin, self.signer, "p", send, run=original_claim))
            self.assertEqual(observed[-1]["payload"], {
                "count": 3, "reason": "overflow", "from": 1000, "to": 1200,
            })

    def test_retention_prunes_old_worktree_records(self):
        outbox = Outbox(self.state, enroll(self.first))
        previous = self.start(outbox, time=1000)
        latest = self.start(outbox, time=1000 + 7 * 86_400 + 1)
        self.assertIsNone(outbox.timeline(previous))
        self.assertEqual(outbox.timeline(latest), {"last_seen": 1000 + 7 * 86_400 + 1,
                                                   "outcome": "unknown"})


def live(binary, root, origin, installed_plugin=None, *, installed_launcher=False):
    """Exercise actual signed receipts and generation fencing on a test service."""
    project = "host-activity-" + uuid.uuid4().hex
    env = {k: v for k, v in os.environ.items() if not k.startswith("TIXOLOGY_")}
    env.update(XDG_CONFIG_HOME=str(root / "config"), XDG_STATE_HOME=str(root / "state"))
    operator = {**env, "TIXOLOGY_SECRET_KEY": f"{1:064x}"}
    reporter = {**env, "TIXOLOGY_SECRET_KEY": f"{2:064x}"}

    def invoke(*args, signer=operator, body=None, target=project):
        if body is not None:
            args += ("--json", "-")
        return json.loads(subprocess.check_output(
            [binary, "--origin", origin, "--project", target, *args],
            cwd=root, env=signer, input=json.dumps(body), text=True, timeout=15,
        ))

    invoke("bootstrap")
    invoke("request", "POST", "/nodes", body=dict(id="ticket", path="/task/ticket/", title="Action trial"))
    principal = subprocess.check_output([binary, "pubkey"], cwd=root, env=reporter, text=True).strip()
    invoke("request", "POST", "/grants", body=dict(
        id="reporter", parent_id="root-task", recipient=principal, branch="/task/ticket/",
        actions=["read", "claim"],
    ))
    claim = invoke("request", "POST", "/tasks/ticket/claim", signer=reporter, body={"lease_seconds": 300})
    before = invoke("status", "ticket")
    outbox = Outbox(root / "outbox", "a" * 32)
    run_id = outbox.begin(origin, principal, project, "ticket", claim["generation"], "codex")
    repo = root / "checkout"
    subprocess.run(["git", "init", "-q", repo], env=env, check=True)
    files = Batches(10, PathPolicy(repo, "git", env))
    files.observe(dict(op="create", path="visible.txt"))
    files.observe(dict(op="modify", path="visible.txt"))
    files.observe(dict(op="rename", path=".env.private", destination="saved.txt"))
    now = int(time.time())
    outbox.record(run_id, files.flush(now), now)
    if installed_plugin is not None:
        from test_command_activity import collect_live
        collect_live(outbox, run_id, root, installed_plugin)
        assert b"private-output" not in outbox.path.read_bytes()

    def send(route, body):
        return send_action(binary, origin, project, reporter, time.monotonic() + 3, route, body)

    missing_receipts = {"run_start", "file_batch"}
    def disconnect_after_commit(route, body):
        result = send(route, body)
        assert result == ("accepted", None), result
        kind = body.get("events", [{}])[0].get("type")
        if kind in missing_receipts:
            missing_receipts.remove(kind)
            return "pending", "transport_unavailable"
        return result

    while missing_receipts:
        assert not outbox.flush(origin, principal, project, disconnect_after_commit)
    outbox = Outbox(outbox.path.parent, outbox.worktree)
    if installed_plugin is not None:
        def lose_last_command_receipt(route, body):
            result = send(route, body)
            event = body["events"][0]
            if event["type"] == "command_execution" and event["payload"]["exit_code"] == 0:
                assert result == ("accepted", None)
                return "pending", "transport_unavailable"
            return result
        assert not outbox.flush(origin, principal, project, lose_last_command_receipt)
        assert outbox.deliveries(run_id)[-1] == ("command_execution", "pending", "transport_unavailable")
    assert not missing_receipts
    assert invoke("status", "ticket") == before
    page = invoke("actions", "list", "ticket")
    accepted_files = [event["payload"] for event in page["actions"] if event["type"] == "file_batch"]
    assert accepted_files == [{"changes": [
        {"operation": "create", "path": "visible.txt"},
        {"operation": "rename", "destination": "saved.txt"},
    ]}], accepted_files
    expected_commands = []
    if installed_plugin is not None:
        graph = invoke("request", "GET", "/tasks/ticket/command-executions")["graph"]["@graph"]
        assert sorted(row["exit_code"] for row in graph) == [0, 7, 143], graph
        assert len({row["event_id"] for row in graph}) == 3
        assert all(row["run_id"] == run_id and row["generation"] == claim["generation"] for row in graph)
        assert all("duration_ms" not in row and "signal" not in row for row in graph)
        assert {row["command"] for row in graph} == {"[redacted]", "git [redacted]"}
        expected_commands = [("command_execution", "accepted", None)] * 3
    files.observe(dict(op="create", path="pending.txt"))
    now = int(time.time())
    outbox.record(run_id, files.flush(now), now)
    late_commands = []
    if installed_plugin is not None:
        outbox.record(run_id, [("command_execution", {
            "command": "git [redacted]", "completed_at_ms": now * 1000, "exit_code": 0,
        })], now)
        late_commands = [("command_execution", "undelivered", "action_stale_claim")]
    outbox.end(run_id, "success")
    invoke("request", "POST", "/tasks/ticket/force", body={"lease_seconds": 300})
    restarted = Outbox(outbox.path.parent, outbox.worktree)
    assert restarted.flush(origin, principal, project, send)
    assert restarted.deliveries(run_id) == [
        ("registration", "accepted", None), ("run_start", "accepted", None),
        ("file_batch", "accepted", None), *expected_commands,
        ("file_batch", "undelivered", "action_stale_claim"), *late_commands,
        ("run_end", "undelivered", "action_stale_claim"),
    ]
    page = invoke("actions", "list", "ticket")
    assert [event["type"] for event in page["actions"]] == [
        "run_start", "file_batch", *(kind for kind, _, _ in expected_commands),
    ], page
    assert restarted.timeline(run_id)["outcome"] == "success"
    if installed_launcher:
        from test_command_activity import launch_live
        launch_live(binary, root, origin, project, invoke)


def profile(workload):
    target = ("https://example.invalid", "b" * 64, "profile")
    with tempfile.TemporaryDirectory(prefix="tix-activity-profile-") as directory:
        outbox = Outbox(Path(directory) / "state", "a" * 32)
        started = time.perf_counter()
        admitted = 0
        for _ in range(workload):
            run_id = outbox.begin(*target, "ticket", "c" * 64, "codex")
            if run_id:
                outbox.end(run_id, "success")
                admitted += 1
        queued = time.perf_counter()
        attempted = 0

        def send(_route, _body):
            nonlocal attempted
            attempted += 1
            return "accepted", None

        assert outbox.flush(*target, send)
        print(f"{workload} runs attempted; {admitted} admitted; {attempted} records; "
              f"{outbox.path.stat().st_size} SQLite bytes; queue {queued - started:.3f}s; "
              f"drain {time.perf_counter() - queued:.3f}s (in-process receipts)")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--profile"]:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--profile", required=True, type=int, metavar="RUNS")
        args = parser.parse_args()
        if args.profile < 1:
            parser.error("--profile requires a positive workload")
        profile(args.profile)
    elif sys.argv[1:2] == ["--live"]:
        import run
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--live", required=True, type=Path, metavar="CLI")
        parser.add_argument("--native-server", type=Path)
        parser.add_argument("--installed-plugin", type=Path)
        parser.add_argument("--installed-launcher", action="store_true",
                            help="test real Codex with a fresh plugin installation and private credentials")
        parser.add_argument("hosts", nargs="+", choices=("native", "worker"))
        args = parser.parse_args()
        for name in args.hosts:
            host = getattr(run, name)
            options = {"executable": args.native_server.resolve()} if args.native_server and name == "native" else {}
            with tempfile.TemporaryDirectory(prefix="tix-activity-qa-") as directory:
                root = Path(directory).resolve()
                started = time.perf_counter()
                with host(root / "db", **options) as origin:
                    live(args.live.resolve(), root, origin, args.installed_plugin,
                         installed_launcher=args.installed_launcher)
                    commands = ", three commands with replay and a fenced late command" if args.installed_plugin else ""
                    print(f"{name}: one accepted file batch after replay, one fenced file batch{commands}, and exit in "
                          f"{time.perf_counter() - started:.3f}s")
    else:
        unittest.main()
