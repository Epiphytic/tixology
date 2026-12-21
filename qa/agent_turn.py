"""Adapter regression tests with a controlled tix process at the delivery boundary."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import hashlib
import fcntl
import importlib
import importlib.util
import json
import os
import runpy
import signal
import sqlite3
import stat
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

PLUGIN = Path(__file__).resolve().parents[1] / "integrations/agent-turn"
HOOK = PLUGIN / "scripts/turn-update.py"


class LargeOntologyIntake(unittest.TestCase):
    def test_read_limit_matches_single_publication_and_allows_filtered_parts(self):
        with mock.patch.object(sys, "path", [str(PLUGIN / "scripts"), *sys.path]):
            read = runpy.run_path(str(PLUGIN / "scripts/read-ontology.py"))["read_source"]
        limit = 5 * 1024 * 1024 // 2
        delivery = dict(protocol="rdf-stage-v1", route="/imports/rdf-stage/read",
                        parts=64, bytes=limit)
        source = dict(destination="/spec/repository/", source="specification",
                      version=7, delivery=delivery)

        def part(*args, **kwargs):
            query = json.loads(kwargs["input"])
            index = query["part"]
            return mock.Mock(stdout=json.dumps(dict(
                **query, turtle="é" * (limit // 128),
                next_part=index + 1 if index < 63 else None,
            )))

        with mock.patch.dict(read.__globals__, tix_binary=lambda: "tix"), \
                mock.patch.object(subprocess, "run", side_effect=part) as run:
            self.assertEqual(len(read(source)), limit)
            self.assertEqual(run.call_count, 64)
            run.reset_mock()
            for field, value in (("bytes", limit + 1), ("parts", 65)):
                with self.assertRaises(ValueError):
                    read(dict(source, delivery={**delivery, field: value}))
            run.assert_not_called()
            with self.assertRaises(ValueError):
                read(dict(source, delivery={**delivery, "bytes": limit - 1}))
            run.side_effect = lambda *a, **kw: mock.Mock(stdout=json.dumps(dict(
                **json.loads(kw["input"]), turtle="", next_part=None)))
            self.assertEqual(read(dict(source, delivery={**delivery, "parts": 1})), b"")


    def test_staged_ontology_uses_signed_part_reads_without_prompt_data(self):
        with tempfile.TemporaryDirectory() as state:
            state = Path(state)
            context = state / "context.json"
            route = "/imports/rdf-stage/read"
            turtle = '<urn:large:subject> <urn:large:predicate> "staged content" .\n'
            source = {
                "destination": "/spec/repository/", "source": "specification", "version": 7,
                "delivery": {"protocol": "rdf-stage-v1", "route": route, "parts": 2,
                             "bytes": 2 * len(turtle.encode())},
            }
            binary = state / "tix"
            binary.write_text(
                f"#!{sys.executable}\n"
                "import json, os, sys\n"
                f"assert sys.argv[1:] == ['request', 'POST', {route!r}, '--json', '-']\n"
                "query = json.load(sys.stdin)\n"
                f"assert query == dict(destination={source['destination']!r}, source='specification', "
                "version=7, part=query['part'])\n"
                "if query['part'] == 1 and os.getenv('TEST_DENY_LAST'):\n"
                "    sys.exit(1)\n"
                f"print(json.dumps(dict(**query, turtle={turtle!r}, "
                "next_part=1 if query['part'] == 0 else None)))\n"
            )
            binary.chmod(0o700)
            env = {**os.environ, "PYTHONPATH": str(PLUGIN / "scripts"),
                   "TIXOLOGY_CLAIM_CONTEXT": str(context), "TIXOLOGY_TURN_BINARY": str(binary)}
            payload = {"task": {"id": "job"}, "context": {},
                       "intake": {"project_ontologies": [source], "decisions": [], "specifications": []}}
            prepared = subprocess.run(
                [sys.executable, "-c",
                 "import json, sys; from pathlib import Path; from intake import save_payload, start_content; "
                 "path = Path(sys.argv[1]); save_payload(path, json.load(sys.stdin)); print(start_content(path))",
                 context],
                input=json.dumps(payload), env=env, capture_output=True, text=True, check=True,
            )
            self.assertIn("read-ontology.py", prepared.stdout)
            self.assertNotIn("staged content", prepared.stdout)
            self.assertEqual(context.stat().st_mode & 0o777, 0o600)
            command = [sys.executable, PLUGIN / "scripts/read-ontology.py",
                       "--destination", "/spec/repository/", "specification"]
            accepted = subprocess.run(command, env=env, capture_output=True, text=True)
            self.assertEqual(accepted.returncode, 0, accepted.stderr)
            self.assertEqual(accepted.stdout, turtle * 2)
            denied = subprocess.run(command, env={**env, "TEST_DENY_LAST": "1"},
                                    capture_output=True, text=True)
            self.assertNotEqual(denied.returncode, 0)
            self.assertEqual(denied.stdout, "")


class HostReceiptIdentity(unittest.TestCase):
    def test_birth_probe_runs_once_and_follows_the_same_receipt(self):
        with mock.patch.object(sys, "path", [str(PLUGIN / "scripts"), *sys.path]):
            heartbeat_module = importlib.import_module("lease_heartbeat")
        start = "501 Tue Dec  8 17:16:35 2026"
        for identity in (start, None):
            with self.subTest(identity=identity), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "binding.json"
                heartbeat = heartbeat_module.LeaseHeartbeat(
                    "fixture", {"TIXOLOGY_TURN_BINDING": str(path)}, {"ticket": "sample"}
                )
                with mock.patch.object(heartbeat, "unchanged", return_value=True), mock.patch.object(
                    heartbeat_module, "process_start", create=True,
                    side_effect=(identity, "501 different host"),
                ) as probe:
                    for state, exit_status in (("running", None), ("running", None), ("review_required", 0)):
                        heartbeat.record(state, 142, exit_status)
                        saved = json.loads(heartbeat_module.exit_receipt(path).read_text())
                        self.assertIn("process_start", saved)
                        self.assertEqual(saved["process_start"], identity)
                    probe.assert_called_once_with(142)


class StatusReconciliationBudget(unittest.TestCase):
    """Replay a long signed history through a fake transport on a fake clock."""

    SIGNER = "a" * 64
    RETAINED = ("codex:first", "codex:second")

    def setUp(self):
        with mock.patch.object(sys, "path", [str(PLUGIN / "scripts"), *sys.path]):
            spec = importlib.util.spec_from_file_location("turn_update_budget", HOOK)
            self.hook = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(self.hook)
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        directory = Path(temporary.name).resolve()
        directory.chmod(0o700)
        self.path = directory / "binding.json"
        self.path.write_text(json.dumps(dict(project="p", ticket="t", claim="c", origin="https://example.invalid",
                                             signer=self.SIGNER, generation="b" * 64)))
        self.path.chmod(0o600)
        self.binding = dict(project="p", ticket="t", claim="c")
        self.journal = self.path.with_suffix(".json.sqlite3")
        with closing(sqlite3.connect(self.journal)) as database:
            self.hook.bind_outbox(database, self.binding, ["profile", "fixture"])
            with database:
                for turn_id in self.RETAINED:
                    payload = {**self.binding, "turn_id": turn_id, "comment": f"{turn_id} finished."}
                    database.execute("INSERT INTO updates (turn_id, payload, state, delivery) "
                                     "VALUES (?, ?, NULL, 'accepted')", (turn_id, json.dumps(payload)))
        self.selection = ["pointer", str(directory / "identity.json"), "broker", self.SIGNER]
        environment = mock.patch.dict(os.environ, {"TIXOLOGY_TURN_BINARY": "/fixture/tix"}, clear=True)
        environment.start()
        self.addCleanup(environment.stop)
        self.now = 1000.0
        clock = mock.patch("time.monotonic", side_effect=lambda: self.now)
        clock.start()
        self.addCleanup(clock.stop)

    def history(self, pages, at=None):
        """Return 20 rows per page with retained receipts at the given sequences."""
        rows = [dict(sequence=seq, kind="comment", comment="filler") for seq in range(1, pages * 20 + 1)]
        for seq, turn_id in zip(at or (pages * 20 - 1, pages * 20), self.RETAINED):
            rows[seq - 1].update(kind="turn_update", task_id="t", claim_id="c", owner=self.SIGNER, state=None,
                                 turn_id=turn_id, comment=f"{turn_id} finished.")
        return rows

    def transport(self, rows, latency=1.0, stall=None, generation="b" * 64):
        calls = []

        def run(command, *, timeout, **_):
            self.assertEqual(command[:5], ["/fixture/tix", "--origin", "https://example.invalid", "--project", "p"])
            args = command[5:]
            calls.append((args, timeout))
            delay = stall if stall is not None and len(calls) == 7 else latency
            if delay >= timeout:
                self.now += timeout
                raise subprocess.TimeoutExpired(command, timeout)
            self.now += delay
            if args == ["session", "check"]:
                output = ""
            elif args == ["pubkey"]:
                output = self.SIGNER
            elif args == ["status", "t"]:
                output = json.dumps(dict(id="t", status="claimed", claimant=self.SIGNER, generation=generation))
            elif args == ["request", "GET", "/tasks/t/intake"]:
                output = json.dumps(dict(project="p", ticket="t", claim_id="c"))
            else:
                self.assertEqual(args[:3], ["comments", "t", "--after"])
                after = int(args[3])
                page = [row for row in rows if row["sequence"] > after][:20]
                cursor = page[-1]["sequence"] if page else after
                more = cursor < rows[-1]["sequence"]
                output = json.dumps(dict(updates=page, cursor=cursor, next_cursor=cursor if more else None))
            return subprocess.CompletedProcess(command, 0, output, "")
        return calls, mock.patch.object(self.hook.subprocess, "run", side_effect=run)

    def reconcile(self):
        with closing(sqlite3.connect(self.journal)) as database:
            with self.assertRaises(self.hook.OutboxBindingMismatch) as mismatch:
                self.hook.bind_outbox(database, self.binding, self.selection)
            return self.hook.reconcile_status(database, self.path, self.binding, self.selection,
                                              mismatch.exception)

    @staticmethod
    def pages_read(calls):
        return [int(args[3]) for args, _ in calls if args[0] == "comments"]

    @property
    def hint(self):
        return self.path.with_suffix(".json.status-hint")

    def attempts(self, rows, limit, **options):
        """Repeat timed-out reconciliations until one succeeds and return each attempt's pages."""
        before, history = self.journal.read_bytes(), []
        for _ in range(limit):
            start = self.now
            calls, transport = self.transport(rows, **options)
            with transport:
                try:
                    result = self.reconcile()
                except (subprocess.TimeoutExpired, ValueError):
                    result = None
            history.append(self.pages_read(calls))
            self.assertLessEqual(self.now - start, self.hook.STATUS_TOTAL_SECONDS)
            self.assertEqual(self.journal.read_bytes(), before)
            if result is not None:
                return result, history
        self.fail(f"no reconciliation after {limit} attempts: {history}")

    def partial_hint(self, rows):
        """Leave the hint of one real attempt that times out before the final receipt."""
        _, transport = self.transport(rows)
        with transport, self.assertRaises(subprocess.TimeoutExpired):
            self.reconcile()
        self.assertTrue(self.hint.is_file(), "a timed-out attempt must leave a resumable hint")
        self.assertEqual(self.hint.stat().st_mode & 0o777, 0o600)
        return json.loads(self.hint.read_text())

    def test_long_signed_history_reconciles_within_independent_call_limits(self):
        before = self.journal.read_bytes()
        calls, transport = self.transport(self.history(pages=15))
        with transport:
            rows = self.reconcile()
        self.assertEqual(rows, [dict(turn_id=turn_id, state=None, delivery="accepted") for turn_id in self.RETAINED])
        self.assertEqual(sum(args[0] == "comments" for args, _ in calls), 15)
        self.assertGreater(self.now - 1000.0, 15)
        self.assertTrue(all(timeout <= 15 for _, timeout in calls))
        self.assertEqual(calls[-1][0], ["status", "t"])
        self.assertEqual(self.journal.read_bytes(), before)
        self.assertFalse(self.hint.exists())

    def test_worker_cleanup_removes_only_the_private_cursor(self):
        with mock.patch.object(sys, "path", [str(PLUGIN / "scripts"), *sys.path]):
            from worker_loop import clean
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for is_link in (False, True):
                folder = root / str(is_link)
                folder.mkdir(mode=0o700)
                binding = folder / "binding.json"
                binding.touch(mode=0o600)
                hint = folder / "binding.json.status-hint"
                if is_link:
                    hint.symlink_to(root / "foreign")
                else:
                    hint.write_text("{}")
                    hint.chmod(0o600)
                activation = folder / ("activation-" + "a" * 32 + ".json")
                session = folder / ("activation-" + "a" * 32 + ".session.json")
                activation.touch(mode=0o600)
                session.touch(mode=0o600)
                clean(binding)
                self.assertFalse(activation.exists())
                self.assertFalse(session.exists())
                self.assertEqual(folder.exists(), is_link)
                self.assertEqual(hint.is_symlink(), is_link)

    def test_short_history_succeeds_without_a_hint(self):
        calls, transport = self.transport(self.history(pages=1))
        with transport:
            self.assertEqual(len(self.reconcile()), 2)
        self.assertEqual(self.pages_read(calls), [0])
        self.assertFalse(self.hint.exists())

    def test_stalled_signed_call_fails_closed_and_a_retry_resumes(self):
        before = self.journal.read_bytes()
        rows = self.history(pages=3)
        calls, transport = self.transport(rows, stall=60)
        with transport, self.assertRaises(subprocess.TimeoutExpired):
            self.reconcile()
        self.assertEqual(calls[6][1], 15)
        self.assertEqual(len(calls), 7)
        self.assertEqual(self.journal.read_bytes(), before)
        calls, transport = self.transport(rows)
        with transport:
            self.assertEqual(len(self.reconcile()), 2)
        self.assertEqual(self.pages_read(calls), [40], "the retry resumes at the stalled page")
        self.assertEqual(self.journal.read_bytes(), before)

    def test_total_reconciliation_limit_holds_for_an_unbounded_history(self):
        before = self.journal.read_bytes()
        start = self.now
        calls, transport = self.transport(self.history(pages=200))
        with transport, self.assertRaises(subprocess.TimeoutExpired):
            self.reconcile()
        self.assertLessEqual(self.now - start, self.hook.STATUS_TOTAL_SECONDS)
        self.assertLess(len(calls), 200)
        self.assertEqual(self.journal.read_bytes(), before)

    def test_fast_history_beyond_one_hundred_pages_reconciles_in_one_attempt(self):
        calls, transport = self.transport(self.history(pages=150), latency=0)
        with transport:
            self.assertEqual(len(self.reconcile()), 2)
        self.assertEqual(len(self.pages_read(calls)), 150)

    def test_per_attempt_page_limit_resumes_on_the_next_attempt(self):
        with mock.patch.object(self.hook, "STATUS_MAX_PAGES", 10):
            result, history = self.attempts(self.history(pages=25), limit=3, latency=0)
        self.assertEqual(len(result), 2)
        self.assertEqual([len(pages) for pages in history], [10, 10, 5])
        self.assertEqual([pages[0] for pages in history], [0, 200, 400])

    def test_slow_history_resumes_across_bounded_attempts(self):
        # The first receipt is early, so later attempts must refetch its signed page.
        rows = self.history(pages=60, at=(45, 1200))
        result, history = self.attempts(rows, limit=5)
        self.assertEqual(result, [dict(turn_id=turn_id, state=None, delivery="accepted") for turn_id in self.RETAINED])
        self.assertEqual(len(history), 4)
        self.assertEqual(history[0][0], 0)
        for previous, pages in zip(history, history[1:]):
            self.assertEqual(pages[0], 40, "each attempt refetches the candidate page of the first receipt")
            self.assertEqual(pages[1], previous[-1], "each attempt resumes at the page that timed out")
        self.assertFalse(self.hint.exists())

    def test_tampered_hints_cannot_establish_a_reconciliation(self):
        rows = self.history(pages=40, at=(45, 790))
        hint = self.partial_hint(rows)
        self.assertEqual(hint["candidates"], {"codex:first": 40})
        before = self.journal.read_bytes()
        missing = [dict(row, comment="different") if row.get("turn_id") else row for row in rows]
        forged = (
            hint,
            {**hint, "scanned": 800, "candidates": {"codex:first": 40, "codex:second": 780}},
            {**hint, "candidates": {"codex:first": 40, "codex:second": 780}, "matched": ["codex:second"]},
        )
        for value in forged:
            with self.subTest(hint=value):
                self.hint.write_text(json.dumps(value))
                self.hint.chmod(0o600)
                calls, transport = self.transport(missing, latency=0)
                with transport, self.assertRaisesRegex(ValueError, "signed receipts"):
                    self.reconcile()
                self.assertEqual(self.journal.read_bytes(), before)
                self.assertIn(0, self.pages_read(calls), "a hint that fails must fall back to a fresh scan")
        corrupt = (
            "not json", "[]", json.dumps({**hint, "pin": "0" * 64}), json.dumps({**hint, "scanned": -1}),
            json.dumps({**hint, "scanned": 10_000}), json.dumps({**hint, "candidates": {"codex:first": 0}}),
            json.dumps({**hint, "candidates": {"codex:first": "40"}}),
        )
        for value in corrupt:
            with self.subTest(hint=value):
                self.hint.write_text(value)
                self.hint.chmod(0o600)
                calls, transport = self.transport(rows, latency=0)
                with transport:
                    self.assertEqual(len(self.reconcile()), 2)
                self.assertEqual(self.journal.read_bytes(), before)
        self.hint.write_text(json.dumps(hint))
        self.hint.chmod(0o644)
        calls, transport = self.transport(rows, latency=0)
        with transport:
            self.assertEqual(len(self.reconcile()), 2)
        self.assertEqual(self.pages_read(calls)[0], 0, "a shared-readable hint is ignored")

    def test_hint_from_a_stale_generation_is_not_used(self):
        rows = self.history(pages=40, at=(45, 790))
        hint = self.partial_hint(rows)
        before = self.journal.read_bytes()
        calls, transport = self.transport(rows, latency=0, generation="f" * 64)
        with transport, self.assertRaises(self.hook.OutboxBindingMismatch):
            self.reconcile()
        self.assertEqual(self.pages_read(calls), [])
        self.assertEqual(json.loads(self.hint.read_text()), hint)
        self.path.write_text(json.dumps({**json.loads(self.path.read_text()), "generation": "f" * 64}))
        calls, transport = self.transport(rows, latency=0, generation="f" * 64)
        with transport:
            self.assertEqual(len(self.reconcile()), 2)
        self.assertEqual(self.pages_read(calls)[:3], [0, 20, 40])
        self.assertEqual(self.journal.read_bytes(), before)


    def reconcile_within(self, seconds, rows):
        """Run one reconciliation in a thread so a blocking hint read cannot hang the suite."""
        outcome = {}

        def target():
            try:
                outcome["rows"] = self.reconcile()
            except BaseException as error:
                outcome["error"] = error

        _, transport = self.transport(rows, latency=0)
        with transport:
            worker = threading.Thread(target=target, daemon=True)
            worker.start()
            worker.join(seconds)
            blocked = worker.is_alive()
            if blocked and stat.S_ISFIFO(os.lstat(self.hint).st_mode):
                # Release a reader that is blocked in open() so the thread ends.
                os.close(os.open(self.hint, os.O_WRONLY | os.O_NONBLOCK))
                worker.join(5)
        self.assertFalse(blocked, "opening the hint blocked the reconciliation")
        if "error" in outcome:
            raise outcome["error"]
        return outcome["rows"]

    def test_fifo_hint_does_not_block_and_is_not_replaced(self):
        os.mkfifo(self.hint, 0o600)
        self.assertEqual(len(self.reconcile_within(2, self.history(pages=3))), 2)
        self.assertTrue(stat.S_ISFIFO(os.lstat(self.hint).st_mode), "a foreign FIFO is left in place")

    def test_oversized_hint_is_ignored_before_parsing(self):
        rows = self.history(pages=40, at=(45, 790))
        hint = self.partial_hint(rows)
        self.hint.write_text(json.dumps(hint) + " " * (2 * self.hook.STATUS_HINT_MAX_BYTES))
        calls, transport = self.transport(rows, latency=0)
        with transport, mock.patch.object(self.hook.json, "loads", wraps=json.loads) as parse:
            self.assertEqual(len(self.reconcile()), 2)
        self.assertEqual(self.pages_read(calls)[0], 0, "an oversized hint selects a fresh scan")
        self.assertFalse(any(len(call.args[0]) > self.hook.STATUS_HINT_MAX_BYTES for call in parse.call_args_list))

    def test_unusable_hint_locations_do_not_fail_a_valid_reconciliation(self):
        rows = self.history(pages=5)
        before = self.journal.read_bytes()
        self.hint.mkdir(mode=0o700)
        (self.hint / "foreign").write_text("keep")
        calls, transport = self.transport(rows, latency=0)
        with transport:
            self.assertEqual(len(self.reconcile()), 2)
        self.assertEqual((self.hint / "foreign").read_text(), "keep")
        self.assertEqual(self.journal.read_bytes(), before)
        self.assertEqual(sorted(p.name for p in self.path.parent.iterdir()),
                         sorted(["binding.json", "binding.json.sqlite3", "binding.json.status-hint"]))

    def test_foreign_objects_beside_the_hint_are_never_unlinked(self):
        rows = self.history(pages=5)
        target = self.path.parent / "foreign-target"
        target.write_text("keep")
        predictable = self.path.parent / f"{self.hint.name}.{os.getpid()}.tmp"
        predictable.write_text("keep")
        self.hint.symlink_to(target)
        _, transport = self.transport(rows, latency=0)
        with transport:
            self.assertEqual(len(self.reconcile()), 2)
        self.assertTrue(self.hint.is_symlink(), "a symlinked hint is neither followed nor removed")
        self.assertEqual(target.read_text(), "keep")
        self.assertEqual(predictable.read_text(), "keep")
        self.assertFalse([p for p in self.path.parent.iterdir() if p.name.endswith(".tmp") and p != predictable])

    def test_read_only_file_system_does_not_fail_a_valid_reconciliation(self):
        rows = self.history(pages=40, at=(45, 790))
        self.partial_hint(rows)
        read_only = OSError(30, "Read-only file system")
        _, transport = self.transport(rows, latency=0)
        with transport, mock.patch.object(self.hook.tempfile, "mkstemp", side_effect=read_only), \
                mock.patch.object(Path, "unlink", side_effect=read_only):
            self.assertEqual(len(self.reconcile()), 2)
        self.assertTrue(self.hint.is_file())

    def test_reconciliation_resumes_when_hint_removal_is_denied(self):
        rows = self.history(pages=40, at=(45, 790))
        self.partial_hint(rows)
        before = self.journal.read_bytes()
        calls, transport = self.transport(rows, latency=0)
        with transport, mock.patch.object(Path, "unlink", autospec=True,
                                          side_effect=PermissionError("hint removal denied")) as unlink:
            self.assertEqual(len(self.reconcile()), 2)
        unlink.assert_called_once_with(self.hint, missing_ok=True)
        self.assertEqual(self.pages_read(calls)[:2], [40, 400], "the hint still resumes the scan")
        self.assertEqual(self.journal.read_bytes(), before)
        self.assertTrue(self.hint.is_file(), "the hint stays when it cannot be removed")


class AgentTurn(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name).resolve()
        self.binding = self.directory / "binding.json"
        self.binding.write_text(json.dumps({"project": "p", "ticket": "t", "claim": "c"}))
        self.binding.chmod(0o600)
        self.lifecycle_log = self.directory / "lifecycle.jsonl"
        self.binary_log = self.directory / "deliveries.jsonl"
        self.trace_log = self.directory / "trace.jsonl"
        binary = self.directory / "tix"
        binary.write_text(
            f"#!{sys.executable}\n"
            "import hashlib, json, os, signal, sys, time\n"
            "archive_binding = json.loads(os.environ.get('TEST_ARCHIVE_BINDING', '{}'))\n"
            "if sys.argv[1:2] == ['--origin']:\n"
            "    assert sys.argv[2:5] == [archive_binding.get('origin', 'https://example.invalid'), '--project', archive_binding.get('project', 'p')]\n"
            "    del sys.argv[1:5]\n"
            "if sys.argv[1:2] == ['activity-watch-files']:\n"
            "    print(json.dumps({'ready': True}), flush=True)\n"
            "    emitted = False\n"
            "    for request in sys.stdin:\n"
            "        if not emitted and os.path.isfile('started'):\n"
            "            print(json.dumps({'op': 'create', 'path': 'started'}), flush=True)\n"
            "            emitted = True\n"
            "        print(json.dumps({'flushed': True}), flush=True)\n"
            "    sys.exit(0)\n"
            "with open(os.environ['TEST_BUDGET_LOG'], 'a') as output:\n"
            "    print(json.dumps([sys.argv[1:3], os.environ.get('TIXOLOGY_RECOVERY_BUDGET_MS')]), file=output)\n"
            "if path := os.environ.get('TEST_EACH_CALL'):\n"
            "    with open(path, 'a') as output: print(json.dumps(sys.argv[1:]), file=output)\n"
            "if sys.argv[1:] == ['session', 'check']:\n"
            "    sys.exit(0 if os.environ.get('TEST_SESSION_ACTIVE') == '1' else 1)\n"
            "if sys.argv[1:3] == ['session', 'run']:\n"
            "    command = sys.argv[sys.argv.index('--') + 1:]\n"
            "    if os.environ.get('TEST_SESSION_FAILURE'): sys.exit(42)\n"
            "    with open(os.environ['TEST_SESSION_LOG'], 'a') as output: print('start', file=output)\n"
            "    os.execvpe(command[0], command, {**os.environ, 'TEST_SESSION_ACTIVE': '1', 'TIXOLOGY_SESSION_SOCKET': '/fake', 'TIXOLOGY_SESSION_CAPABILITY': 'fake'})\n"
            "if os.environ.get('TEST_REQUIRE_SESSION') and sys.argv[1:3] != ['credentials', 'workspace']:\n"
            "    assert os.environ.get('TEST_SESSION_ACTIVE') == '1'\n"
            "if sys.argv[1:] == ['turn-update', '--capabilities']:\n"
            "    if os.environ.get('TEST_STOCK_HANDOFF_CLI'): sys.exit(2)\n"
            "    print(json.dumps({'protocols': ['detached-review-v1']})); sys.exit(0)\n"
            "if sys.argv[1:] == ['pubkey']:\n"
            "    print(os.environ.get('TEST_BROKER_KEY', 'a' * 64))\n"
            "    sys.exit(0)\n"
            "if '/actions' in ' '.join(sys.argv) and 'POST' in sys.argv:\n"
            "    assert os.environ['TIXOLOGY_SESSION_CAPABILITY'] == 'fake'\n"
            "    lookup = sys.argv.index('POST')\n"
            "    route, body = sys.argv[lookup + 1], json.load(sys.stdin)\n"
            "    with open(os.environ['TEST_ACTIONS_LOG'], 'a') as log:\n"
            "        print(json.dumps([route, body]), file=log)\n"
            "    if route.endswith('/runs'):\n"
            "        gate = os.environ.get('TEST_ACTIONS_WAIT_FOR_HOST')\n"
            "        if gate:\n"
            "            from pathlib import Path\n"
            "            while not Path(gate).exists(): time.sleep(0.01)\n"
            "        print(json.dumps({'binding': body}))\n"
            "    else:\n"
            "        event = body['events'][0]\n"
            "        if event['type'] == 'run_end' and (os.environ.get('TEST_ACTIONS_COMPLETE') or os.environ.get('TEST_HANDOFF_REJECT_FLUSH')):\n"
            "            print('tix: HTTP 409 Conflict', file=sys.stderr)\n"
            "            print(json.dumps({'code': 'action_stale_claim'}), file=sys.stderr)\n"
            "            sys.exit(1)\n"
            "        print(json.dumps({'receipts': [{'event_id': event['event_id'], 'cursor': 'f' * 32}]}))\n"
            "    sys.exit(0)\n"
            "if sys.argv[1] == 'read':\n"
            "    sys.exit(int(os.environ.get('TEST_SIGNED_READ_EXIT', '0')))\n"
            "if sys.argv[1:] == ['ready']:\n"
            "    print('[]')\n"
            "    sys.exit(0)\n"
            "if sys.argv[1:3] == ['credentials', 'workspace']:\n"
            "    if not os.environ.get('TEST_WORKSPACE'): sys.exit(2)\n"
            "    wrong_workspace = os.getcwd() == os.environ.get('TEST_OTHER_WORKSPACE')\n"
            "    workspace = json.loads(os.environ['TEST_WORKSPACE'])\n"
            "    if wrong_workspace: workspace.update(profile='different-worktree', public_key='b' * 64)\n"
            "    print(json.dumps(workspace))\n"
            "    sys.exit(0)\n"
            "if sys.argv[1] == 'credentials':\n"
            "    if sys.argv[2] == 'gc' and os.environ.get('TEST_BLOCK_GC'):\n"
            "        print('started', flush=True)\n"
            "        sys.stdin.read()\n"
            "    with open(os.environ['TEST_LIFECYCLE_LOG'], 'a') as output:\n"
            "        print(json.dumps(sys.argv[2:]), file=output)\n"
            "    sys.exit(0)\n"
            "from pathlib import Path\n"
            "args = sys.argv[1:]\n"
            "if args[:1] == ['--project']: args = args[2:]\n"
            "if args[:2] == ['trace', 'inspect']:\n"
            "    if os.environ.get('TEST_OLD_CLI'): sys.exit(2)\n"
            "    print(json.dumps({'enabled': os.environ.get('TEST_TRACE') == '1'}))\n"
            "    sys.exit(0)\n"
            "if args[:2] == ['trace', 'record']:\n"
            "    selectors = {k.removeprefix('TIXOLOGY_TRACE_'): v for k,v in os.environ.items() if k.startswith('TIXOLOGY_TRACE_')}\n"
            "    with open(os.environ['TEST_TRACE_LOG'], 'a') as output:\n"
            "        print(json.dumps([args[2:], selectors, sys.stdin.read()]), file=output)\n"
            "    print(json.dumps({'recorded': True}))\n"
            "    sys.exit(int(os.environ.get('TEST_TRACE_EXIT', '0')))\n"
            "calls = Path(os.environ['TEST_BINARY_LOG']).with_suffix('.claims')\n"
            "cli_name = os.environ.get('TEST_CLI_NAME', 'tix')\n"
            "if sys.argv[1:] == ['claim-next', '--help']:\n"
            "    print('Usage: tix claim-next [--wait]'); sys.exit(0)\n"
            "def brief(binding, revision, resumed):\n"
            "    task = dict(id=binding['ticket'], document={'description':'Required assignment'}, status='claimed')\n"
            "    payload = dict(format='execution-brief-v1', project=binding['project'], generation=binding['generation'],\n"
            "                   revision=revision, task=task, progress=dict(next_action='resume' if resumed else 'start'),\n"
            "                   policy=dict(ready=True,requirements=[],conflicts=[],missing_permissions=[]),\n"
            "                   input_revisions=dict(pinned=revision), workflow=None, state=None, review='pending',\n"
            "                   rules=[{'body':'REQUIRED_RULE'}], references=[{'body':'REQUIRED_REFERENCE'}],\n"
            "                   dependencies=[], pending_changes=[], blockers=[], verification=[])\n"
            "    wire = json.dumps(payload, sort_keys=True, separators=(',', ':')).encode()\n"
            "    result = dict(payload=payload, sha256=hashlib.sha256(wire).hexdigest())\n"
            "    if os.environ.get('TEST_INVALID_BRIEF'): result['sha256'] = 'd' * 64\n"
            "    print(json.dumps(dict(task=dict(id=binding['ticket']), claim_id=binding['claim'],\n"
            "                          generation=binding['generation'], revision=revision, resumed=resumed,\n"
            "                          token='FIXTURE_LEASE_SECRET', execution_brief=result)))\n"
            "if sys.argv[1:3] == ['secrets', 'claim-readiness']:\n"
            "    print(json.dumps({'status': 'not_required'})); sys.exit(0)\n"
            "if sys.argv[1:] == ['claim-next', '--capabilities']:\n"
            "    if os.environ.get('TEST_EXECUTION_BRIEF'):\n"
            "        print(json.dumps({'protocols': ['bound-claim-next-v1', 'execution-brief-v1']})); sys.exit(0)\n"
            "    if not os.environ.get('TEST_BOUND_CLAIM_READ'): sys.exit(2)\n"
            "    print(json.dumps({'protocols': ['bound-claim-next-v1']})); sys.exit(0)\n"
            "if sys.argv[1:] == ['claim-next', '--execution-brief']:\n"
            "    bound = json.loads(Path(os.environ['TIXOLOGY_TURN_BINDING']).read_text())\n"
            "    brief(bound, int(os.environ.get('TEST_CLAIM_REVISION', 1)), bool(os.environ.get('TEST_EXISTING_BRIEF_SESSION')))\n"
            "    sys.exit(0)\n"
            "if sys.argv[1:] == ['claim-next'] and os.environ.get('TEST_RECOVERY_REVISION'):\n"
            "    bound = json.loads(Path(os.environ['TIXOLOGY_TURN_BINDING']).read_text())\n"
            "    revision = int(os.environ['TEST_RECOVERY_REVISION'])\n"
            "    generation = 'f' * 64 if os.environ.get('TEST_HANDOFF_STALE_GENERATION') else bound['generation']\n"
            "    pending = {'revision':revision} if os.environ.get('TEST_RECOVERY_PENDING') else None\n"
            "    print(json.dumps(dict(task=dict(id=bound['ticket']), claim_id=bound['claim'],\n"
            "                          generation=generation, revision=revision, pending_revision=pending)))\n"
            "    sys.exit(0)\n"
            "if sys.argv[1] == 'claim-next':\n"
            "    assert ('--wait' in sys.argv) == ('TEST_POOL' not in os.environ)\n"
            "    path = Path(sys.argv[sys.argv.index('--turn-binding') + 1])\n"
            "    with calls.open('a') as log: print(path, file=log)\n"
            "    count = len(calls.read_text().splitlines())\n"
            "    if status := os.environ.get('TEST_BRIEF_HTTP_REFUSAL'):\n"
            "        print(f'tix: HTTP {status}', file=sys.stderr); sys.exit(1)\n"

            "    resumed = bool(os.environ.get('TEST_RESUME_FIRST')) and count == 2\n"
            "    ticket = 'ticket-1' if resumed else 'ticket-' + str(count)\n"
            "    if os.environ.get('TEST_RESUME_FIRST') and count > 2:\n"
            "        assert json.loads(calls.with_suffix('.release').read_text())['state'] == 'held'\n"
            "    reference = hashlib.sha256(ticket.encode()).hexdigest()\n"
            "    generation = 'd' if os.environ.get('TEST_RESUME_FIRST') and count > 2 else 'b'\n"
            "    binding = dict(project='p', ticket=ticket, claim=reference, origin='https://example.invalid',\n"
            "                   signer='a' * 64, generation=generation * 64)\n"
            "    binding.update(archive_binding)\n"
            "    path.write_text(json.dumps(binding))\n"
            "    path.chmod(0o600)\n"
            "    revision = int(os.environ.get('TEST_CLAIM_REVISION', 1))\n"
            "    if os.environ.get('TEST_EXECUTION_BRIEF'):\n"
            "        assert '--execution-brief' in sys.argv and '--linked-intake' not in sys.argv\n"
            "        brief(binding, revision, resumed); sys.exit(0)\n"

            "    print(json.dumps(dict(task=dict(id=binding['ticket']), claim_id=binding['claim'], revision=revision, resumed=resumed, token='FIXTURE_LEASE_SECRET', context={'rules': ['PINNED'], 'project_ontologies': ['STALE_GRAPH_ONLY'], 'secrets': ['PRIVATE_CATALOG']})))\n"
            "    sys.exit(0)\n"
            "if sys.argv[1:3] == ['request', 'GET'] and sys.argv[3].endswith('/detached-review'):\n"
            "    if not os.environ.get('TEST_DETACHED_HANDOFF'):\n"
            "        print('tix: HTTP 404', file=sys.stderr); sys.exit(1)\n"
            "    status = dict(protocol='detached-review-v1', supported=True, state=None, task_id=sys.argv[3].split('/')[2])\n"
            "    if os.environ.get('TEST_HANDOFF_STALE_EFFECT'): status.update(generation='b' * 64, owner='a' * 64, state='held', handoff_operation_id='c' * 64)\n"
            "    print(json.dumps(status)); sys.exit(0)\n"
            "if sys.argv[1:3] == ['request', 'GET'] and '/detached-review/receipts/' in sys.argv[3]:\n"
            "    receipt = calls.with_suffix('.release')\n"
            "    if os.environ.get('TEST_RECOVERY_READBACK_FAILED'): sys.exit(3)\n"
            "    if not receipt.exists():\n"
            "        print(cli_name + ': HTTP 404 Not Found\\n{\"error\":\"node not found\"}', file=sys.stderr); sys.exit(1)\n"
            "    value = json.loads(receipt.read_text())\n"
            "    assert value['operation_id'] == sys.argv[3].split('/')[-1]\n"
            "    print(json.dumps(value)); sys.exit(0)\n"
            "if sys.argv[1:3] == ['request', 'GET'] and '/revision/' in sys.argv[3]:\n"
            "    ticket = sys.argv[3].split('/')[2]\n"
            "    if os.environ.get('TEST_RECOVERY_REVISION'):\n"
            "        generation = None if os.environ.get('TEST_RECOVERY_NO_ACK') else 'b' * 64\n"
            "        print(json.dumps(dict(revision=int(os.environ['TEST_RECOVERY_REVISION']), proposal_generation=generation,\n"
            "                              author='c' * 64, task=dict(id=ticket, document={\n"
            "                                  'artifact_head':os.environ.get('TEST_AUTHORIZED_HEAD', os.environ['TEST_RECOVERY_HEAD'])}))))\n"
            "        sys.exit(0)\n"
            "    print(json.dumps(dict(revision=1, task=dict(id=ticket, title='Effective assignment'))))\n"
            "    sys.exit(0)\n"
            "if sys.argv[1:3] == ['request', 'GET'] and '/context' in sys.argv[3]:\n"
            "    revision = int(os.environ.get('TEST_RECOVERY_REVISION', os.environ.get('TEST_CLAIM_REVISION', 1)))\n"
            "    project = archive_binding.get('project', 'p')\n"
            "    print(json.dumps(dict(project=project, revision=revision, scope_digest='0' * 64, pending_revision=None, rules=['PINNED'], project_ontologies=['STALE_GRAPH_ONLY'], secrets=['PRIVATE_CATALOG'], next_cursor=None)))\n"
            "    sys.exit(0)\n"
            "if sys.argv[1:3] == ['request', 'GET'] and '/intake' in sys.argv[3]:\n"
            "    _, _, ticket, route = sys.argv[3].split('/')\n"
            "    assert os.environ['TIXOLOGY_SESSION_CAPABILITY'] == 'fake'\n"
            "    if os.environ.get('TEST_INTAKE_FAILED'): sys.exit(3)\n"
            "    revision = int(os.environ.get('TEST_RECOVERY_REVISION', os.environ.get('TEST_CLAIM_REVISION', 1)))\n"
            "    page_cursor = str(revision) + '.' + '0' * 64\n"
            "    if route.endswith(page_cursor) and os.environ.get('TEST_INTAKE_REPEAT'):\n"
            "        page, cursor = 2, '1.' + '0' * 64\n"
            "    else:\n"
            "        page, cursor = (2, None) if route.endswith(page_cursor) else (1, page_cursor)\n"
            "    reference = json.loads(Path(os.environ['TIXOLOGY_TURN_BINDING']).read_text())['claim']\n"
            "    claim = 'other' if os.environ.get('TEST_INTAKE_WRONG_CLAIM') else reference\n"
            "    graph = 'v' * (200 * 1024) if os.environ.get('TEST_INTAKE_OVERSIZED') else f'{ticket} graph page {page}'\n"
            "    if route.endswith('0' * 64) and os.environ.get('TEST_INTAKE_CHANGED'): graph = 'replaced'\n"
            "    scope = ('1' if os.environ.get('TEST_INTAKE_SCOPE_CHANGED') else '0') * 64\n"
            "    project = archive_binding.get('project', 'p')\n"
            "    print(json.dumps(dict(project=project, ticket=ticket, claim_id=claim, revision=revision, scope_digest=scope,\n"
            "        project_ontologies=[{'turtle': graph}],\n"
            "        specifications=[], rules=['LIVE'], decisions=[], next_cursor=cursor)))\n"
            "    sys.exit(0)\n"
            "if sys.argv[1] == 'comments':\n"
            "    if os.environ.get('TEST_COMMENTS_FAILURE'):\n"
            "        print('fixture sensitive provider error', file=sys.stderr)\n"
            "        sys.exit(int(os.environ['TEST_COMMENTS_FAILURE']))\n"
            "    after = int(sys.argv[sys.argv.index('--after') + 1])\n"
            "    if os.environ.get('TEST_SIGNED_STOP_RECEIPTS'):\n"
            "        rows = []\n"
            "        for seq, line in enumerate(Path(os.environ['TEST_BINARY_LOG']).read_text().splitlines(), 1):\n"
            "            _, row = json.loads(line)\n"
            "            if row['ticket'] == sys.argv[2] and seq > after:\n"
            "                rows.append(dict(sequence=seq, kind='turn_update', task_id=row['ticket'],\n"
            "                    claim_id=row['claim'], owner=os.environ.get('TEST_BROKER_KEY', 'a' * 64), turn_id=row['turn_id'],\n"
            "                    comment=os.environ.get('TEST_RECEIPT_COMMENT', row['comment']), state=row.get('state')))\n"
            "                if os.environ.get('TEST_RECEIPT_FIELD') and seq == 2:\n"
            "                    rows[-1][os.environ['TEST_RECEIPT_FIELD']] = 'different'\n"
            "        page = rows[:1]\n"
            "        cursor = page[-1]['sequence'] if page else after\n"
            "        print(json.dumps(dict(updates=page, cursor=cursor, next_cursor=cursor if len(rows) > 1 else None)))\n"
            "        sys.exit(0)\n"
            "    rows = [] if after >= 5 else [dict(sequence=5,kind='comment',comment='UNTRUSTED')]\n"
            "    print(json.dumps(dict(updates=rows,cursor=5,next_cursor=None)))\n"
            "    sys.exit(0)\n"
            "if sys.argv[1] == 'heartbeat':\n"
            "    assert os.environ.get('TEST_SESSION_ACTIVE') == '1'\n"
            "    assert 'TIXOLOGY_LEASE_TOKEN' not in os.environ\n"
            "    binding = json.loads(Path(os.environ['TIXOLOGY_TURN_BINDING']).read_text())\n"
            "    assert sys.argv[2:] == [binding['ticket'], '--lease-seconds', '900']\n"
            "    if os.environ.get('TEST_HEARTBEATS'):\n"
            "        with open(os.environ['TEST_HEARTBEATS'], 'a') as output: print(json.dumps(binding), file=output)\n"
            "    if os.environ.get('TEST_HEARTBEAT_TRANSIENT') and len(Path(os.environ['TEST_HEARTBEATS']).read_text().splitlines()) == 1:\n"
            "        sys.exit(3)\n"
            "    if os.environ.get('TEST_HEARTBEAT_FINISHED'):\n"
            "        time.sleep(1.5)\n"
            "        Path(os.environ['TEST_HEARTBEAT_FINISHED']).touch()\n"
            "    if os.environ.get('TEST_HEARTBEAT_LOST'):\n"
            "        print('private service diagnostic', file=sys.stderr)\n"
            "        sys.exit(1)\n"
            "    sys.exit(0)\n"
            "if sys.argv[1] == 'status':\n"
            "    deliveries = Path(os.environ['TEST_BINARY_LOG'])\n"
            "    rows = [json.loads(row)[1] for row in deliveries.read_text().splitlines()] if deliveries.exists() else []\n"
            "    binding_path = os.environ.get('TIXOLOGY_TURN_BINDING')\n"
            "    binding = json.loads(Path(binding_path).read_text()) if binding_path and Path(binding_path).exists() else {}\n"
            "    done = calls.with_suffix('.completed-' + binding.get('claim', '')).exists()\n"
            "    if not binding:\n"
            "        done = any(row['ticket'] == sys.argv[2] and row.get('state') == 'completed' for row in rows)\n"
            "    print(json.dumps(dict(id=sys.argv[2], status='completed' if done else 'claimed', claimant=archive_binding.get('signer', 'a' * 64),\n"
            "        generation='f' * 64 if os.environ.get('TEST_HANDOFF_STALE_GENERATION') else archive_binding.get('generation', 'b' * 64))))\n"
            "    sys.exit(0)\n"
            "assert sys.argv[1:] == ['turn-update', '--stdin']\n"
            "if os.environ.get('TEST_ACTIONS_COMPLETE'):\n"
            "    with open(os.environ['TEST_ACTIONS_LOG'], 'a') as log:\n"
            "        print(json.dumps(['complete', {}]), file=log)\n"
            "with Path(os.environ['TEST_BINARY_LOG']).open('a') as output:\n"
            "    if os.environ.get('TIXOLOGY_IDENTITY_FILE'):\n"
            "        profile = json.loads(Path(os.environ['TIXOLOGY_IDENTITY_FILE']).read_text())['profile']\n"
            "    else:\n"
            "        profile = os.environ.get('TIXOLOGY_PROFILE') or json.loads(os.environ['TEST_WORKSPACE'])['profile']\n"
            "        if os.getcwd() == os.environ.get('TEST_OTHER_WORKSPACE'): profile = 'different-worktree'\n"
            "    update = json.load(sys.stdin)\n"
            "    if update.get('state') == 'completed' and os.environ.get('TEST_REVIEW_STATE') in ('deferred', 'pre_merge'):\n"
            "        sys.exit(1)\n"
            "    print(json.dumps([profile, update]), file=output)\n"
            "if update.get('protocol') == 'detached-review-v1':\n"
            "    value = dict(released=True, task_id=update['ticket'], claim_id=update['claim'],\n"
            "        generation=update['generation'], revision=update['revision'], operation_id=update['operation_id'],\n"
            "        state='awaiting_review' if update['action']=='submit' else 'held')\n"
            "    value.update(owner=os.environ.get('TEST_BROKER_KEY', 'a' * 64), artifact_head=update.get('artifact_head'), next_owner=update.get('next_owner'))\n"
            "    if os.environ.get('TEST_HANDOFF_FALSE_RECEIPT'): value['generation']='f'*64\n"
            "    if os.environ.get('TEST_RECOVERY_REJECTED') and os.environ['TEST_RECOVERY_REJECTED'] == update.get('artifact_head'):\n"
            "        if os.environ.get('TEST_RECOVERY_UNKNOWN'):\n"
            "            print('tix: request outcome unknown: HTTP 409 Conflict', file=sys.stderr); sys.exit(3)\n"
            "        print('fixture diagnostic before the terminal error', file=sys.stderr)\n"
            "        print(cli_name + ': HTTP 409 Conflict', file=sys.stderr)\n"
            "        print(json.dumps({'error':'legacy review requires a new artifact head'}), file=sys.stderr)\n"
            "        sys.exit(1)\n"
            "    if os.environ.get('TEST_HANDOFF_CONFLICT'):\n"
            "        print('fixture diagnostic before the terminal error', file=sys.stderr)\n"
            "        print(cli_name + ': HTTP 409 Conflict', file=sys.stderr); sys.exit(1)\n"
            "    receipt = calls.with_suffix('.release')\n"
            "    first = not receipt.exists()\n"
            "    if not first: assert json.loads(receipt.read_text()) == value\n"
            "    receipt.write_text(json.dumps(value))\n"

            "    if os.environ.get('TEST_HANDOFF_KILL_PARENT'): os.kill(os.getppid(), signal.SIGKILL)\n"
            "    if first and os.environ.get('TEST_HANDOFF_LOST_RESPONSE'): sys.exit(3)\n"
            "    if os.environ.get('TEST_HANDOFF_NO_RETIREMENT'): sys.exit(3)\n"
            "    print(json.dumps(value)); sys.exit(0)\n"
            "if os.environ.get('TEST_KILL_DELIVERY_HOOK'): os.kill(os.getppid(), signal.SIGKILL)\n"
            "time.sleep(float(os.environ.get('TEST_DELAY', '0')))\n"
            "exit_status = int(os.environ.get('TEST_EXIT_STATUS', '0'))\n"
            "if exit_status == 0 and update.get('state') == 'completed':\n"
            "    calls.with_suffix('.completed-' + update['claim']).touch()\n"
            "sys.exit(exit_status)\n"
        )
        binary.chmod(0o700)
        # An enrolled developer home would inject release flags into the fake host.
        codex_home = self.directory / "codex-home"
        codex_home.mkdir(mode=0o700)
        self.env = {
            **os.environ,
            "CODEX_HOME": str(codex_home),
            "TIXOLOGY_PROFILE": "fixture",
            "TIXOLOGY_TURN_BINDING": str(self.binding),
            "TIXOLOGY_TURN_BINARY": str(binary),
            "TEST_BINARY_LOG": str(self.binary_log),
            "TEST_TRACE_LOG": str(self.trace_log),
            "TEST_BUDGET_LOG": str(self.directory / "budgets.jsonl"),
            "TEST_SESSION_LOG": str(self.directory / "session.log"),
            "TEST_LIFECYCLE_LOG": str(self.lifecycle_log),
        }
        for option in tuple(self.env):
            if option.startswith("TIXOLOGY_TRACE_"):
                self.env.pop(option)
        for option in ("TIXOLOGY_TURN_STATE", "TIXOLOGY_TURN_COMMENT", "TIXOLOGY_SESSION_SOCKET",
                       "TIXOLOGY_SESSION_CAPABILITY", "TIXOLOGY_KEYCHAIN", "TIXOLOGY_RECOVERY_BUDGET_MS",
                       "TIXOLOGY_IDENTITY_FILE", "TIXOLOGY_ORIGIN", "TIXOLOGY_PROJECT",
                       "TIXOLOGY_HANDOFF_CHECKPOINTS", "TIXOLOGY_CODEX_RELEASE_PIN"):
            self.env.pop(option, None)
        self.codex = {
            "hook_event_name": "Stop",
            "turn_id": "codex-turn-1",
            "last_assistant_message": "private response",
        }

    def invoke(self, event=None, mode="stop", **overrides):
        return subprocess.run(
            [sys.executable, str(HOOK), mode],
            input=json.dumps(event or self.codex),
            env={**self.env, **overrides}, cwd=self.directory,
            capture_output=True, text=True, timeout=30,
        )

    def deliveries(self):
        if self.binary_log.exists():
            return [json.loads(line) for line in self.binary_log.read_text().splitlines()]
        return []

    def generation_binding(self, ticket="t", claim="c"):
        self.binding.write_text(json.dumps(dict(
            project="p", ticket=ticket, claim=hashlib.sha256(claim.encode()).hexdigest(),
            origin="https://example.invalid", signer="a" * 64, generation="b" * 64,
        )))

    def launch_trace_fixture(self, host, *, cwd=None, command_json=False, **overrides):
        previous = json.loads(self.binding.read_text())
        if not previous.get("generation"):
            self.generation_binding(previous["ticket"], previous["claim"])
        host_program = self.directory / host
        event = {
            "hook_event_name": "UserPromptSubmit",
            "session_id": "f21af5df-2222-4444-aaaa-202020202020",
            "turn_id" if host == "codex" else "prompt_id": "fedcba9876543210fedcba9876543210",
            "prompt": "" if "TEST_EMPTY_PROMPT" in overrides else "Assignment, line one.\nAssignment, line two.",
            "tool_input": "FIXTURE_SECRET_TOOL_INPUT",
            "transcript_path": str(self.directory / "DO_NOT_OPEN"),
        }
        host_program.write_text(
            f"#!{sys.executable}\n"
            "import json, os, subprocess, sys\n"
            "from pathlib import Path\n"
            "if sys.argv[1:3] == ['exec', '--json']:\n"
            "    print(json.dumps(dict(type='item.completed', item=dict(type='command_execution', "
            "id='item_1', status='failed', command='git -c private-value', exit_code=7))), flush=True)\n"
            "if os.environ.get('TEST_ACTIONS_WAIT_FOR_HOST'):\n"
            "    Path(os.environ['TEST_ACTIONS_WAIT_FOR_HOST']).touch()\n"
            "if os.environ.get('TEST_ACTIONS_FILE'):\n"
            "    Path('started').touch()\n"
            f"event = {event!r}\n"
            f"subprocess.run([sys.executable, {str(HOOK.with_name('intake-hook.py'))!r}, '--assigned-hook'], check=True, "
            "input=json.dumps(dict(hook_event_name='SessionStart', source='startup', "
            "session_id='f21af5df-2222-4444-aaaa-202020202020')), text=True, stdout=subprocess.PIPE)\n"
            "prompt_hook = subprocess.run([sys.executable, sys.argv[-1], '--assigned-hook'], check=True, "
            "input=json.dumps(event), text=True, stdout=subprocess.PIPE)\n"
            "assert json.loads(prompt_hook.stdout) == {}\n"
            "if 'TEST_DUPLICATE_PROMPT' in __import__('os').environ:\n"
            "    subprocess.run([sys.executable, sys.argv[-1], '--assigned-hook'], check=True, text=True, "
            "input=json.dumps(dict(event, prompt='FIXTURE_SECRET_HOST_NOTIFICATION')))\n"
            "event.update(hook_event_name='Stop', last_assistant_message='FIXTURE_SECRET_REPLY')\n"
            f"subprocess.run([sys.executable, {str(HOOK)!r}, 'stop', '--assigned-hook'], check=True, "
            "input=json.dumps(event), text=True)\n"
        )
        host_program.chmod(0o700)
        return subprocess.run(
            [sys.executable, HOOK.with_name("agent-launch.py"), "--",
             host_program, *(["exec", "--json"] if command_json else []), HOOK.with_name("trace-hook.py")],
            env={**self.env, **overrides}, cwd=cwd or self.directory, capture_output=True, text=True,
        )

    def trace_rows(self):
        return [json.loads(line) for line in self.trace_log.read_text().splitlines()]

    def launch_activity_fixture(self, *, command_json=False, **overrides):
        repo = self.directory / "repo"
        repo.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
        self.generation_binding()
        actions = self.directory / "actions.jsonl"
        self.activity_home = self.directory / "outside" / "state"
        result = self.launch_trace_fixture("codex", cwd=repo, command_json=command_json, TEST_ACTIONS_LOG=str(actions),
                                           XDG_STATE_HOME=str(self.activity_home), **overrides)
        self.assertEqual(result.returncode, 0, result.stderr)
        if command_json:
            self.assertIn("git -c private-value", result.stdout)
        self.assertNotIn(str(self.directory), actions.read_text())
        self.assertNotIn("private-value", actions.read_text())
        return [json.loads(line) for line in actions.read_text().splitlines()]

    def test_launcher_collects_command_json_only_when_enabled(self):
        rows = self.launch_activity_fixture(command_json=True, TIXOLOGY_DEBUG_COMMAND_HISTORY="1")
        registration = rows[0][1]
        commands = [(body["run_id"], event["payload"]) for _, body in rows
                    for event in body.get("events", []) if event["type"] == "command_execution"]
        self.assertEqual(len(commands), 1)
        run, payload = commands[0]
        self.assertEqual(run, registration["run_id"])
        self.assertGreater(payload.pop("completed_at_ms"), 0)
        self.assertEqual(payload, {"command": "git [redacted]", "exit_code": 7})

    def test_launcher_keeps_command_json_stdout_when_disabled(self):
        rows = self.launch_activity_fixture(command_json=True, TIXOLOGY_DEBUG_COMMAND_HISTORY="0")
        self.assertFalse(any(event["type"] == "command_execution" for _, body in rows
                             for event in body.get("events", [])))

    def test_claimed_launcher_delivers_run_start_and_observed_exit(self):
        registration, start, end = self.launch_activity_fixture(
            TEST_ACTIONS_WAIT_FOR_HOST=str(self.directory / "started")
        )
        self.assertEqual(registration[0], "/tasks/t/actions/runs")
        self.assertEqual(registration[1]["generation"], "b" * 64)
        self.assertEqual([start[1]["events"][0]["type"], end[1]["events"][0]["type"]],
                         ["run_start", "run_end"])
        self.assertEqual(end[1]["events"][0]["payload"], {"outcome": "success"})
        self.assertEqual({record[1]["run_id"] for record in (registration, start, end)},
                         {registration[1]["run_id"]})

    def test_completion_flushes_before_release_without_inventing_process_exit(self):
        registration, start, complete, end = self.launch_activity_fixture(
            TEST_ACTIONS_WAIT_FOR_HOST=str(self.directory / "started"),
            TEST_ACTIONS_COMPLETE="1", TIXOLOGY_TURN_STATE="completed",
        )
        self.assertEqual(registration[0], "/tasks/t/actions/runs")
        self.assertEqual(start[1]["events"][0]["type"], "run_start")
        self.assertEqual(complete[0], "complete")
        self.assertEqual(end[1]["events"][0]["type"], "run_end")
        database, = self.activity_home.glob("tixology/action-outbox/*.sqlite3")
        with closing(sqlite3.connect(database)) as outbox:
            self.assertEqual(outbox.execute(
                "SELECT delivery, reason FROM queue WHERE kind = 'run_end'"
            ).fetchone(), ("undelivered", "action_stale_claim"))

    def test_file_batch_delivers_before_completion_inside_one_interval(self):
        registration, start, files, complete, end = self.launch_activity_fixture(
            TEST_ACTIONS_WAIT_FOR_HOST=str(self.directory / "started"),
            TEST_ACTIONS_FILE="1", TEST_ACTIONS_COMPLETE="1", TIXOLOGY_TURN_STATE="completed",
        )
        self.assertEqual(files[1]["run_id"], registration[1]["run_id"])
        self.assertEqual(files[1]["events"][0]["payload"], {"changes": [
            {"operation": "create", "path": "started"},
        ]})
        self.assertEqual(complete[0], "complete")

    def test_trace_captures_only_observed_prompt_and_records_unknown_context(self):
        for host in ("codex", "claude"):
            with self.subTest(host=host):
                self.trace_log.unlink(missing_ok=True)
                result = self.launch_trace_fixture(host, TEST_TRACE="1", TIXOLOGY_TURN_STATE="completed")
                self.assertEqual(result.returncode, 0, result.stderr)
                rows = self.trace_rows()
                self.assertEqual([row[0][0] for row in rows], ["launch", "prompt", "gap", "completion"])
                observed = rows[1]
                self.assertIn(host, observed[0])
                self.assertIn("partial", observed[0])
                self.assertIn("user", observed[0])
                self.assertEqual(observed[2], "Assignment, line one.\nAssignment, line two.")
                self.assertEqual(rows[2][2], "")
                for index in (2, 3):
                    self.assertEqual(observed[1]["SESSION_ID"], rows[index][1]["SESSION_ID"])
                    self.assertEqual(observed[1]["TURN_ID"], rows[index][1]["TURN_ID"])
                self.assertEqual({row[1]["RUN_ID"] for row in rows}, {observed[1]["RUN_ID"]})
                self.assertEqual({row[1]["TICKET_ID"] for row in rows}, {"t"})
                self.assertNotIn("FIXTURE_SECRET_", self.trace_log.read_text())
                self.assertNotIn("DO_NOT_OPEN", self.trace_log.read_text())
                self.binding = self.directory / f"after-{host}.json"
                self.binding.write_text(json.dumps({"project": "p", "ticket": "t", "claim": host}))
                self.binding.chmod(0o600)
                self.env["TIXOLOGY_TURN_BINDING"] = str(self.binding)

    def test_claude_drops_followup_callback_with_same_prompt_id(self):
        result = self.launch_trace_fixture("claude", TEST_TRACE="1", TEST_DUPLICATE_PROMPT="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([row[0][0] for row in self.trace_rows()], ["launch", "prompt", "gap", "gap"])
        self.assertNotIn("FIXTURE_SECRET_HOST_NOTIFICATION", self.trace_log.read_text())

    def test_claude_marks_empty_first_submission_before_notifying(self):
        result = self.launch_trace_fixture("claude", TEST_TRACE="1", TEST_DUPLICATE_PROMPT="1",
                                           TEST_EMPTY_PROMPT="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([row[0][0] for row in self.trace_rows()], ["launch", "gap", "gap"])
        self.assertNotIn("FIXTURE_SECRET_HOST_NOTIFICATION", self.trace_log.read_text())

    def test_old_cli_without_trace_still_delivers(self):
        result = self.launch_trace_fixture("codex", TEST_OLD_CLI="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.trace_log.exists())
        self.assertEqual(len(self.deliveries()), 1)

    def test_retry_uses_original_trace_after_launcher_exits(self):
        pending = self.launch_trace_fixture(
            "codex", TEST_TRACE="1", TIXOLOGY_TURN_STATE="completed", TEST_EXIT_STATUS="3",
        )
        self.assertNotEqual(pending.returncode, 0)
        self.assertEqual([row[0][0] for row in self.trace_rows()], ["launch", "prompt", "gap"])
        retried = self.invoke(mode="retry", TEST_TRACE="1")
        self.assertEqual(retried.returncode, 0, retried.stderr)
        original = self.trace_rows()[1][1]
        rows = self.trace_rows()[3:]
        self.assertEqual([row[0][0] for row in rows], ["retry", "completion"])
        for row in rows:
            self.assertEqual(row[1], original)

    def test_disabled_trace_records_no_events(self):
        result = self.launch_trace_fixture("codex")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.trace_log.exists())

    def test_trace_failure_does_not_prevent_stop_delivery(self):
        result = self.launch_trace_fixture("claude", TEST_TRACE="1", TEST_TRACE_EXIT="3")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.deliveries()), 1)
        self.assertIn("trace", result.stderr.lower())
        self.assertNotIn("FIXTURE_SECRET_", result.stderr)

    def test_comment_hook_resumes_without_repeating_or_injecting_peer_text(self):
        for host, event, field in (
            ("codex", {"hook_event_name": "PostToolUse"}, "hookSpecificOutput"),
            ("antigravity", {"hookEventName": "PreInvocation"}, "injectSteps"),
        ):
            if host == "antigravity":
                self.binding = self.directory / "other.json"
                self.binding.write_text(json.dumps(dict(project="p", ticket="t", claim="other")))
                self.binding.chmod(0o600)
                self.env["TIXOLOGY_TURN_BINDING"] = str(self.binding)
            result = self.invoke(event, mode="comments")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(field, json.loads(result.stdout))
            self.assertIn("tix comments t --after 0", result.stdout)
            self.assertNotIn("UNTRUSTED", result.stdout)
            again = self.invoke(event, mode="comments")
            self.assertEqual(json.loads(again.stdout), {})

    def test_stop_sends_one_comment_without_assistant_text_or_state(self):
        for _ in range(2):
            result = self.invoke()
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout), {})
        self.assertEqual(self.deliveries(), [["fixture", {
            "project": "p", "ticket": "t", "claim": "c", "turn_id": "codex:codex-turn-1",
            "comment": "Codex turn finished.",
        }]])

    def test_completion_records_expected_revision(self):
        result = self.invoke(TIXOLOGY_TURN_STATE="completed", TIXOLOGY_TURN_REVISION="12")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.deliveries()[0][1]["revision"], 12)

    def test_claude_distinguishes_two_prompts_in_one_session(self):
        for prompt in ("first", "second"):
            response = self.invoke({"hook_event_name": "Stop", "session_id": "claude-session", "prompt_id": prompt})
            self.assertEqual(response.returncode, 0, response.stderr)
        self.assertEqual([payload["turn_id"] for _, payload in self.deliveries()], [
            "claude:claude-session:first", "claude:claude-session:second",
        ])

    def test_antigravity_ignores_background_stop_and_distinguishes_identical_prompts(self):
        transcript = self.directory / "transcript.jsonl"
        event = {
            "hookEventName": "Stop", "conversationId": "antigravity-session",
            "transcriptPath": str(transcript), "fullyIdle": False,
        }
        self.assertEqual(self.invoke(event).returncode, 0)
        self.assertEqual(self.deliveries(), [])
        event["fullyIdle"] = True
        steps = [
            {"type": "USER_INPUT", "step_index": 0, "created_at": "23:50", "content": "same"},
            {"type": "PLANNER_RESPONSE", "step_index": 1},
            {"type": "USER_INPUT", "step_index": 2, "created_at": "23:51", "content": "same"},
        ]
        for index in (1, 1, 3):
            transcript.write_text("".join(json.dumps(step) + "\n" for step in steps[:index]))
            response = self.invoke(event)
            self.assertEqual(response.returncode, 0, response.stderr)
        deliveries = self.deliveries()
        self.assertEqual(len(deliveries), 2)
        self.assertNotEqual(deliveries[0][1]["turn_id"], deliveries[1][1]["turn_id"])

    def test_antigravity_does_not_finish_on_continuation_cancel_or_child_stop(self):
        transcript = self.directory / "agy-final.jsonl"
        transcript.write_text(json.dumps({"type": "USER_INPUT", "step_index": 0,
                                          "created_at": "23:50", "content": "fixture"}) + "\n")
        event = {"hookEventName": "Stop", "conversationId": "root", "rootConversationId": "root",
                 "transcriptPath": str(transcript), "fullyIdle": True,
                 "executionNum": 0, "continuationActive": False, "terminationReason": "NO_TOOL_CALL"}
        for override in ({"executionNum": 1, "continuationActive": True},
                         {"executionNum": 2},
                         {"terminationReason": "USER_CANCELED"},
                         {"terminationReason": "MAX_TOKEN_BUDGET_EXCEEDED"},
                         {"conversationId": "child"}):
            with self.subTest(override=override):
                result = self.invoke({**event, **override})
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.deliveries(), [])
        self.assertEqual(self.invoke(event).returncode, 0)
        self.assertEqual(len(self.deliveries()), 1)

    def child_budgets(self, command):
        path = Path(self.env["TEST_BUDGET_LOG"])
        if not path.exists():
            return []
        rows = [json.loads(line) for line in path.read_text().splitlines()]
        return [budget for args, budget in rows if args[0] == command]

    def assert_short_delivery_contention_recovers(self, invoke):
        lock_path = self.binding.with_suffix(self.binding.suffix + ".lock")
        outbox = self.binding.with_suffix(self.binding.suffix + ".sqlite3")
        with ThreadPoolExecutor(max_workers=1) as pool:
            with lock_path.open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                delivery = pool.submit(invoke, TIXOLOGY_RECOVERY_BUDGET_MS="3000")
                # Allow time for a delayed launch. The hook starts its own
                # 3000 ms budget at entry, before it attempts to acquire the lock.
                deadline = time.monotonic() + 30
                while time.monotonic() < deadline and not delivery.done():
                    if outbox.exists():
                        with closing(sqlite3.connect(outbox)) as db:
                            found = db.execute(
                                "SELECT name FROM sqlite_master WHERE name='delivery_lock_recovery'"
                            ).fetchone()
                            if found and db.execute(
                                "SELECT count FROM delivery_lock_recovery WHERE event='contended'"
                            ).fetchone():
                                break
                    time.sleep(0.01)
                else:
                    self.fail("hook did not record contention before delivery")
                self.assertEqual(self.deliveries(), [])
            result = delivery.result(timeout=4)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.deliveries()), 1)
        self.assertEqual(
            json.loads(self.invoke(mode="recovery-status").stdout),
            {"delivery_lock": {"contended": 1, "recovered": 1, "exhausted": 0}},
        )
        self.assertEqual(json.loads(self.invoke(mode="status").stdout), [
            {"turn_id": "codex:codex-turn-1", "state": None, "delivery": "accepted"}
        ])

    def test_short_delivery_lock_contention_recovers_with_private_counts(self):
        self.assert_short_delivery_contention_recovers(self.invoke)

    def test_short_delivery_contention_after_delayed_hook_start(self):
        def delayed_invoke(**overrides):
            time.sleep(3.2)
            return self.invoke(**overrides)

        self.assert_short_delivery_contention_recovers(delayed_invoke)

    def test_zero_budget_delivery_lock_contention_keeps_payload_pending(self):
        lock_path = self.binding.with_suffix(self.binding.suffix + ".lock")
        with lock_path.open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            result = self.invoke(TIXOLOGY_RECOVERY_BUDGET_MS="0")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("pending", result.stderr)
        self.assertEqual(self.deliveries(), [])
        self.assertEqual(
            json.loads(self.invoke(mode="recovery-status").stdout),
            {"delivery_lock": {"contended": 1, "recovered": 0, "exhausted": 1}},
        )
        self.assertEqual(json.loads(self.invoke(mode="status").stdout), [
            {"turn_id": "codex:codex-turn-1", "state": None, "delivery": "pending"}
        ])

    def test_busy_counter_database_does_not_reject_pending_delivery(self):
        lock_path = self.binding.with_suffix(self.binding.suffix + ".lock")
        outbox = self.binding.with_suffix(self.binding.suffix + ".sqlite3")
        with mock.patch.object(sys, "path", [str(HOOK.parent), *sys.path]):
            acquire = runpy.run_path(str(HOOK))["acquire_delivery_lock"]
        with lock_path.open("a") as holder:
            fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertIn("pending", self.invoke(TIXOLOGY_RECOVERY_BUDGET_MS="0").stderr)
            with (closing(sqlite3.connect(outbox, timeout=0.25)) as database,
                  closing(sqlite3.connect(outbox)) as writer):
                writer.execute("BEGIN IMMEDIATE")
                with lock_path.open("a") as contender:
                    self.assertFalse(acquire(database, contender, time.monotonic()))
                self.assertEqual(database.execute("PRAGMA busy_timeout").fetchone(), (250,))
                self.assertEqual(database.execute("SELECT delivery FROM updates").fetchall(), [("pending",)])

    def test_invalid_and_overflowing_budget_still_enqueue_stop(self):
        for turn, budget in [("malformed", "not-a-budget"), ("overflow", "18446744073709551616")]:
            attempt = self.invoke({**self.codex, "turn_id": turn},
                                  TIXOLOGY_RECOVERY_BUDGET_MS=budget, TEST_EXIT_STATUS="3")
            self.assertIn("remains pending", attempt.stderr)
        self.assertEqual([row["delivery"] for row in json.loads(self.invoke(mode="status").stdout)],
                         ["pending", "pending"])
        self.assertEqual(len(self.child_budgets("turn-update")), 2)
        self.assertTrue(all(0 < int(budget) <= 15000 for budget in self.child_budgets("turn-update")))

    def test_turn_recovery_shares_one_budget_across_outbox_rows(self):
        for turn in ("first", "second"):
            attempt = self.invoke({**self.codex, "turn_id": turn}, TIXOLOGY_RECOVERY_BUDGET_MS="0")
            self.assertIn("pending", attempt.stderr)
        self.assertEqual(self.deliveries(), [])
        result = self.invoke(mode="retry", TIXOLOGY_RECOVERY_BUDGET_MS="2000", TEST_DELAY=".05")
        self.assertEqual(result.returncode, 0, result.stderr)
        first, second = map(int, self.child_budgets("turn-update"))
        self.assertLess(second, first)
        self.assertLess(first, 2000)
        self.assertEqual([payload["turn_id"] for _, payload in self.deliveries()],
                         ["codex:first", "codex:second"])

    def test_exhausted_recovery_still_queues_workspace_bound_stop(self):
        self.env.pop("TIXOLOGY_PROFILE")
        self.env["TEST_WORKSPACE"] = self.workspace()
        result = self.invoke(TIXOLOGY_RECOVERY_BUDGET_MS="0")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("pending", result.stderr)
        self.assertEqual(self.deliveries(), [])
        self.assertEqual(self.child_budgets("credentials"), [None])
        self.assertEqual(json.loads(self.invoke(mode="status").stdout)[0]["delivery"], "pending")

    def test_exhausted_comments_budget_is_silent_in_workspace_mode(self):
        self.env.pop("TIXOLOGY_PROFILE")
        self.env["TEST_WORKSPACE"] = self.workspace()
        result = self.invoke(mode="comments", TIXOLOGY_RECOVERY_BUDGET_MS="0")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout), {})
        self.assertEqual(result.stderr, "")
        self.assertEqual(self.child_budgets("comments"), [])

    def test_turn_recovery_expiration_leaves_pending_with_only_one_child_attempt(self):
        result = self.invoke(TIXOLOGY_RECOVERY_BUDGET_MS="1000", TEST_DELAY="2")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stderr.count("pending"), 1)
        self.assertEqual(len(self.deliveries()), 1)
        self.assertLess(int(self.child_budgets("turn-update")[0]), 1000)
        pending = json.loads(self.invoke(mode="status").stdout)
        self.assertEqual(pending[0]["delivery"], "pending")
        self.assertEqual(self.invoke(mode="retry").returncode, 0)
        self.assertEqual(self.deliveries()[0], self.deliveries()[1])

    def test_comment_hook_shortens_cli_budget_without_injecting_transient_errors(self):
        first = self.invoke(mode="comments", TEST_COMMENTS_FAILURE="3")
        self.assertEqual(first.returncode, 0)
        self.assertEqual(json.loads(first.stdout), {})
        self.assertEqual(first.stderr, "")
        self.assertLess(int(self.child_budgets("comments")[0]), 4000)
        next_check = self.invoke(mode="comments")
        self.assertIn("1 new informational comment", next_check.stdout)

    def invoke_with_cleanup_clock(self, after_delivery):
        # Advance the hook clock after the real fixture CLI confirms the turn.
        # Give the fixture process its own watchdog, independent of that clock.
        command = """
import runpy, select, subprocess, sys, time
from pathlib import Path
hook, after_delivery = sys.argv[1:]
sys.path.insert(0, str(Path(hook).parent))
now = 10.0
time.monotonic = lambda: now
run = subprocess.run

def run_child(args, **options):
    global now
    if args[1:2] == ["turn-update"]:
        result = run(args, **{**options, "timeout": 5})
        now += float(after_delivery)
        return result
    if args[1:] == ["credentials", "gc"]:
        # Keep the child blocked on stdin after it logs its budget and signals
        # startup. Trigger the timeout at that point without a scheduler race.
        assert options.pop("timeout") == 0.25
        assert options.pop("check") is False
        options.update(stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        with subprocess.Popen(args, **options) as child:
            try:
                assert select.select([child.stdout], [], [], 5)[0], "GC did not start"
                assert child.stdout.readline() == b"started\\n"
                now += 0.25
                child.wait(timeout=0)
            finally:
                child.kill()
        raise AssertionError("GC exited before the deadline")
    return run(args, **options)

subprocess.run = run_child
sys.argv = [hook, "stop"]
runpy.run_path(hook, run_name="__main__")
"""
        return subprocess.run(
            [sys.executable, "-c", command, str(HOOK), str(after_delivery)],
            input=json.dumps(self.codex), cwd=self.directory,
            env={**self.env, "TIXOLOGY_RECOVERY_BUDGET_MS": "500",
                 "TIXOLOGY_TURN_STATE": "completed", "TEST_BLOCK_GC": "1"},
            capture_output=True, text=True, timeout=15,
        )

    def assert_cleanup_pending_after_accepted_completion(self, result):
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr.count("Credential cleanup is pending."), 1)
        self.assertFalse(self.lifecycle_log.exists())
        accepted = [{"turn_id": "codex:codex-turn-1", "state": "completed", "delivery": "accepted"}]
        self.assertEqual(json.loads(self.invoke(mode="status").stdout), accepted)
        deliveries = self.deliveries()
        self.assertEqual(len(deliveries), 1)
        self.assertEqual(deliveries[0][1]["state"], "completed")
        budgets = self.child_budgets("credentials")
        retry = self.invoke(mode="retry", TIXOLOGY_RECOVERY_BUDGET_MS="0")
        self.assertEqual(retry.returncode, 0, retry.stderr)
        self.assertEqual(retry.stderr, "")
        self.assertEqual(self.deliveries(), deliveries)
        self.assertEqual(self.child_budgets("credentials"), budgets)
        self.assertEqual(json.loads(self.invoke(mode="status").stdout), accepted)

    def test_expired_cleanup_does_not_spawn_gc(self):
        result = self.invoke_with_cleanup_clock(after_delivery=0.5)
        self.assert_cleanup_pending_after_accepted_completion(result)
        self.assertEqual(self.child_budgets("turn-update"), ["450"])
        self.assertEqual(self.child_budgets("credentials"), [])

    def test_timed_out_cleanup_keeps_confirmed_completion_accepted(self):
        result = self.invoke_with_cleanup_clock(after_delivery=0.25)
        self.assert_cleanup_pending_after_accepted_completion(result)
        self.assertEqual(self.child_budgets("turn-update"), ["450"])
        self.assertEqual(self.child_budgets("credentials"), ["225"])

    def test_action_required_comments_error_is_immediate_and_sanitized(self):
        result = self.invoke(mode="comments", TEST_COMMENTS_FAILURE="2")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("could not check ticket comments", result.stderr)
        self.assertNotIn("fixture sensitive provider error", result.stderr)
        self.assertEqual(len(self.child_budgets("comments")), 1)

    def test_network_retry_replays_frozen_payload_and_explicit_state_is_one_use(self):
        attempt = self.invoke(TEST_EXIT_STATUS="3", TIXOLOGY_TURN_STATE="completed", TIXOLOGY_TURN_COMMENT="verified")
        self.assertNotEqual(attempt.returncode, 0)
        self.assertIn("pending", attempt.stderr)
        attempt = self.invoke(mode="retry")
        self.assertEqual(attempt.returncode, 0, attempt.stderr)
        response = self.invoke({**self.codex, "turn_id": "codex-turn-2"}, TIXOLOGY_TURN_STATE="completed")
        self.assertEqual(response.returncode, 0, response.stderr)
        deliveries = self.deliveries()
        self.assertEqual(deliveries[0], deliveries[1])
        self.assertEqual(deliveries[1][1]["state"], "completed")
        self.assertEqual(deliveries[1][1]["comment"], "verified")
        self.assertNotIn("state", deliveries[2][1])

    def test_delivery_hook_death_replays_unacknowledged_payload_after_restart(self):
        first = self.invoke(TEST_KILL_DELIVERY_HOOK="1", TIXOLOGY_TURN_STATE="completed",
                            TIXOLOGY_TURN_COMMENT="completion receipt lost")
        self.assertEqual(first.returncode, -signal.SIGKILL, first.stderr)
        [attempt] = self.deliveries()
        self.assertEqual(attempt[1]["state"], "completed")
        self.assertEqual(attempt[1]["comment"], "completion receipt lost")
        [row] = json.loads(self.invoke(mode="status").stdout)
        self.assertEqual(row["delivery"], "pending")

        accepted = self.invoke(mode="retry", TIXOLOGY_TURN_COMMENT="replacement text")
        self.assertEqual(accepted.returncode, 0, accepted.stderr)
        self.assertEqual(self.deliveries(), [attempt, attempt])
        [row] = json.loads(self.invoke(mode="status").stdout)
        self.assertEqual(row["delivery"], "accepted")
        self.assertEqual(self.invoke(mode="retry").returncode, 0)
        self.assertEqual(self.deliveries(), [attempt, attempt])

    def test_concurrent_stop_is_durable_while_another_delivery_runs(self):
        with ThreadPoolExecutor(max_workers=1) as executor:
            first = executor.submit(self.invoke, TEST_DELAY="1")
            for _ in range(50):
                if len(self.deliveries()) == 1:
                    break
                time.sleep(0.02)
            self.assertEqual(len(self.deliveries()), 1)
            second = self.invoke({**self.codex, "turn_id": "codex-turn-2"},
                                 TIXOLOGY_RECOVERY_BUDGET_MS="0")
            self.assertIn("pending", second.stderr)
            self.assertEqual(first.result().returncode, 0)
        self.assertEqual([payload["turn_id"] for _, payload in self.deliveries()],
                         ["codex:codex-turn-1", "codex:codex-turn-2"])

    def test_launcher_attaches_exact_host_pid_and_collects_after_exit(self):
        launcher = HOOK.with_name("agent-launch.py")
        host_pid = self.directory / "host.pid"
        fake_host = "import os,sys; open(sys.argv[1], 'w').write(str(os.getpid()))"
        result = subprocess.run(
            [sys.executable, str(launcher), "--", sys.executable, "-c", fake_host, str(host_pid)],
            capture_output=True, text=True, env=self.env, cwd=self.directory,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        lifecycle = [json.loads(line) for line in self.lifecycle_log.read_text().splitlines()]
        self.assertEqual(lifecycle, [["attach", "--pid", host_pid.read_text()], ["gc"]])

    def worker_loop(self, complete, *, activity=False, fast_heartbeats=False, death=None, state_dir=None,
                    max_tickets=2, recovery=(), plugin=None):
        hook_path = plugin / "scripts/turn-update.py" if plugin else HOOK
        launcher = hook_path.with_name("agent-launch.py")
        state_dir = state_dir or Path(tempfile.mkdtemp(prefix="worker-", dir=self.directory))
        fake_host = self.directory / ("claude" if activity else "fake-host.py")
        fake_host.write_text(f"#!{sys.executable}\n" + """
import json, os, signal, subprocess, sys
from pathlib import Path
hook, action = sys.argv[-2:]
death = os.environ.get('TEST_HOST_DEATH')
if os.environ.get("TIXOLOGY_INTAKE_HOST") == "claude":
    event = dict(hook_event_name="SessionStart", source="startup",
                 session_id="f21af5df-2222-4444-aaaa-202020202020")
    subprocess.run([sys.executable, Path(hook).with_name("intake-hook.py")], check=True,
                   input=json.dumps(event), text=True, capture_output=True)
raw = Path(os.environ["TIXOLOGY_CLAIM_CONTEXT"]).read_text()
assert all(marker not in raw for marker in ("FIXTURE_LEASE_SECRET", "STALE_GRAPH_ONLY", "PRIVATE_CATALOG"))
if os.environ.get("TEST_ACTIONS_COMPLETE"):
    subprocess.run(["git", "status", "--porcelain"], capture_output=True, check=True)
context = json.loads(raw)
ticket = context["task"]["id"]
if target := os.environ.get("TEST_POOL"):
    with Path(target).open("a") as f:
        print(ticket, os.getppid(), file=f)
    if ticket == "ticket-1":
        if os.environ.get("TEST_INTERRUPT"):
            loop = Path(os.environ["TIXOLOGY_TURN_BINDING"]).parent.parent
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            subprocess.run([sys.executable, Path(hook).with_name("pool_rollout.py"),
                            "immediate", loop], check=True)
            import time
            time.sleep(5)
            Path(target).with_name("survivor").touch()
        binary = Path(target).with_name("tix")
        candidate = binary.with_suffix(".new")
        candidate.write_text(binary.read_text() + "# updated fixture")
        candidate.chmod(0o700)
        candidate.replace(binary)
if os.environ.get("TEST_RESUME_FIRST") and ticket == "ticket-3":
    binding = json.loads(Path(os.environ["TIXOLOGY_TURN_BINDING"]).read_text())
    assert binding["ticket"] == ticket and binding["generation"] == "d" * 64
    assert context["resumed"] is False
if "execution_brief" in context:
    prompt = Path(sys.argv[sys.argv.index("--append-system-prompt-file") + 1]).read_text()
    assert prompt.count("REQUIRED_RULE") == prompt.count("REQUIRED_REFERENCE") == 1
    assert "jq " not in prompt and "FIXTURE_LEASE_SECRET" not in prompt
else:
    assert context["context"]["rules"] == ["PINNED"]
    assert "rules" not in context["intake"]
    assert [g["turtle"] for g in context["intake"]["project_ontologies"]] == [
        f"{ticket} graph page 1", f"{ticket} graph page 2",
    ]
if os.environ.get("TEST_HEARTBEATS"):
    import time
    if os.environ.get("TEST_BINDING_CHANGED"):
        path = Path(os.environ["TIXOLOGY_TURN_BINDING"])
        before = json.loads(path.read_text())
        path.write_text(json.dumps({**before, "claim": "replacement"}))
    else:
        path = Path(os.environ["TEST_HEARTBEATS"])
        target = int(os.environ.get("TEST_HEARTBEAT_TARGET", "1"))
        for _ in range(150):
            if path.is_file() and len(path.read_text().splitlines()) >= target:
                break
            time.sleep(0.02)
        else:
            raise AssertionError("quiet child received no process-bound renewal")
    time.sleep(0.25)
    os.kill(os.getpid(), signal.SIGKILL)
if death == "before-stop":
    os.kill(os.getpid(), signal.SIGKILL)
if os.environ.get("TEST_RECOVERY_STOP_BEFORE_PREPARE"):
    subprocess.run([sys.executable, hook, "stop"], text=True, check=True,
                   input=json.dumps(dict(hook_event_name="Stop", turn_id=str(os.getpid()))))
if os.environ.get("TEST_DETACHED_HANDOFF") and ticket == "ticket-1":
    mode = os.environ["TEST_DETACHED_HANDOFF"]
    operation = "review-ready" if mode == "alias" else f"prepare-{mode}-handoff"
    assert context["handoff_protocol"] == "detached-review-v1"
    if os.environ.get("TEST_EXTERNAL_GATE_EVIDENCE"):
        binding = json.loads(Path(os.environ["TIXOLOGY_TURN_BINDING"]).read_text())
        evidence = dict(binding, turn_id="external-gate-evidence", revision=context["revision"],
                        state="in_progress", comment="External CI check is pending.")
        subprocess.run([os.environ["TIXOLOGY_TURN_BINARY"], "turn-update", "--stdin"],
                       input=json.dumps(evidence), text=True, check=True, capture_output=True)
    if not os.environ.get("TEST_HOLD_WITHOUT_SUCCESSOR"):
        owner = os.environ.get("TEST_HOLD_NEXT_OWNER", "a" * 64)
        argument = owner if mode == "hold" else os.environ.get("TEST_RECOVERY_HEAD")
        if argument is None:
            argument = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
        subprocess.run([sys.executable, hook, operation, argument,
                        "Verified fixture evidence."], check=True)
elif action == "complete":
    subprocess.run([sys.executable, hook, "prepare-completion", "Verified fixture."], check=True)
if os.environ.get("TEST_RECOVERY_NO_STOP") or os.environ.get("TEST_RECOVERY_STOP_BEFORE_PREPARE"):
    sys.exit(0)
subprocess.run([sys.executable, hook, "stop"], text=True, check=True,
               input=json.dumps(dict(hook_event_name="Stop", turn_id=str(os.getpid()))))
if death == "host-and-supervisor":
    marker = Path(os.environ["TIXOLOGY_TURN_BINDING"]).with_suffix(".json.exit.json")
    receipt = json.loads(marker.read_text())
    assert receipt["state"] == "running"
    assert receipt["pid"] == os.getpid()
    assert receipt["supervisor_pid"] == os.getppid()
    os.kill(receipt["supervisor_pid"], signal.SIGKILL)
    import time
    while os.getppid() == receipt["supervisor_pid"]:
        time.sleep(0.01)
    os.kill(os.getpid(), signal.SIGKILL)
if death == "after-stop":
    os.kill(os.getpid(), signal.SIGKILL)
""")
        command = [sys.executable, fake_host]
        cwd = self.directory
        if activity:
            fake_host.chmod(0o700)
            command = [fake_host]
            cwd = self.directory / "repo"
            if not cwd.exists():
                cwd.mkdir()
                subprocess.run(["git", "init", "-q"], cwd=cwd, check=True)
                subprocess.run(
                    ["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                     "-c", "commit.gpgsign=false", "commit", "--allow-empty", "-qm", "Fixture base"],
                    cwd=cwd, check=True,
                )
        limit = [] if recovery else ["--max-tickets", str(max_tickets)]
        signer_pin = []
        if pointer := self.env.get("TIXOLOGY_IDENTITY_FILE"):
            identity = json.loads(Path(pointer).read_text())
            signer_pin = ["--expected-signer", identity["public_key"]]
        args = ["--loop", state_dir, *signer_pin, *limit, *recovery, "--",
                *command, hook_path, "complete" if complete else "comment"]
        launch = [sys.executable, launcher]
        if fast_heartbeats:
            # Run the ordinary worker entry path with a controlled cadence so
            # the fixture tests recurring renewals without a multi-minute wait.
            launch += ["--supervised-loop"]
            code = (
                "import importlib, runpy, sys;"
                "sys.path.insert(0, sys.argv[1]);"
                "heartbeat = importlib.import_module('lease_heartbeat');"
                "heartbeat.RENEW_INTERVAL = heartbeat.RETRY_INTERVAL = 0.5;"
                "sys.argv = sys.argv[2:];runpy.run_path(sys.argv[0], run_name='__main__')"
            )
            launch = [sys.executable, "-c", code, launcher.parent, *launch[1:]]
            self.env.update(TEST_SESSION_ACTIVE="1", TIXOLOGY_SESSION_SOCKET="/fake",
                            TIXOLOGY_SESSION_CAPABILITY="fake")
        env = self.env.copy()
        if death is not None:
            env["TEST_HOST_DEATH"] = death
        result = subprocess.run([*launch, *args], env=env, cwd=cwd, text=True,
                                capture_output=True, timeout=20)
        return result, state_dir

    def test_worker_renews_quiet_process_and_retains_crash_for_review(self):
        heartbeats = self.directory / "heartbeats.jsonl"
        self.env["TEST_HEARTBEATS"] = str(heartbeats)
        self.env["TIXOLOGY_LEASE_TOKEN"] = "do-not-use-in-launcher"
        result, state = self.worker_loop(complete=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(heartbeats.exists(), result.stderr)
        [heartbeat] = [json.loads(row) for row in heartbeats.read_text().splitlines()]
        [receipt] = state.glob("*/binding.json.exit.json")
        exit_record = json.loads(receipt.read_text())
        self.assertEqual(heartbeat["claim"], hashlib.sha256(b"ticket-1").hexdigest())
        self.assertEqual(exit_record["binding"], heartbeat)
        self.assertEqual(exit_record["exit_status"], 137)
        self.assertEqual(exit_record["state"], "review_required")
        self.assertEqual(self.deliveries(), [])
        self.assertNotIn("do-not-use-in-launcher", result.stderr + receipt.read_text())

    def test_worker_renews_repeatedly_without_turn_events(self):
        heartbeats = self.directory / "heartbeats.jsonl"
        self.env.update(TEST_HEARTBEATS=str(heartbeats), TEST_HEARTBEAT_TARGET="3")
        result, state = self.worker_loop(complete=False, fast_heartbeats=True)
        self.assertNotEqual(result.returncode, 0)
        rows = [json.loads(row) for row in heartbeats.read_text().splitlines()]
        self.assertEqual(len(rows), 3)
        self.assertTrue(all(row == rows[0] for row in rows))
        [receipt] = state.glob("*/binding.json.exit.json")
        self.assertEqual(json.loads(receipt.read_text())["renewal"], "confirmed")
        self.assertEqual(self.deliveries(), [])

    def test_worker_recovers_from_transient_renewal_failure(self):
        heartbeats = self.directory / "heartbeats.jsonl"
        self.env.update(TEST_HEARTBEATS=str(heartbeats), TEST_HEARTBEAT_TARGET="2",
                        TEST_HEARTBEAT_TRANSIENT="1")
        result, state = self.worker_loop(complete=False, fast_heartbeats=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(len(heartbeats.read_text().splitlines()), 2)
        [receipt] = state.glob("*/binding.json.exit.json")
        self.assertEqual(json.loads(receipt.read_text())["renewal"], "confirmed")

    def test_worker_settles_in_flight_renewal_on_host_exit(self):
        heartbeats = self.directory / "heartbeats.jsonl"
        finished = self.directory / "heartbeat-finished"
        self.env.update(TEST_HEARTBEATS=str(heartbeats), TEST_HEARTBEAT_FINISHED=str(finished))
        result, state = self.worker_loop(complete=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(heartbeats.exists(), result.stderr)
        self.assertTrue(finished.exists())
        self.assertEqual(len(heartbeats.read_text().splitlines()), 1)
        [receipt] = state.glob("*/binding.json.exit.json")
        self.assertEqual(json.loads(receipt.read_text())["exit_status"], 137)

    def test_worker_stops_renewing_rejected_lease(self):
        self.env["TEST_HEARTBEATS"] = str(self.directory / "heartbeats.jsonl")
        self.env["TEST_HEARTBEAT_LOST"] = "1"
        result, state = self.worker_loop(complete=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(Path(self.env["TEST_HEARTBEATS"]).exists(), result.stderr)
        [receipt] = state.glob("*/binding.json.exit.json")
        self.assertEqual(json.loads(receipt.read_text())["renewal"], "unconfirmed")
        self.assertEqual(self.deliveries(), [])
        self.assertNotIn("private service diagnostic", result.stderr + receipt.read_text())

    def test_worker_never_renews_replacement_binding(self):
        self.env["TEST_HEARTBEATS"] = str(self.directory / "heartbeats.jsonl")
        self.env["TEST_BINDING_CHANGED"] = "1"
        result, state = self.worker_loop(complete=False)
        self.assertNotEqual(result.returncode, 0)
        [receipt] = state.glob("*/binding.json.exit.json")
        record = json.loads(receipt.read_text())
        self.assertEqual(record["renewal"], "binding_changed")
        self.assertEqual(record["binding"]["claim"], hashlib.sha256(b"ticket-1").hexdigest())
        self.assertFalse(Path(self.env["TEST_HEARTBEATS"]).exists())
        self.assertEqual(self.deliveries(), [])

    def test_worker_loop_preserves_distinct_run_bindings_across_handoff(self):
        actions = self.directory / "actions.jsonl"
        self.env.update(TEST_ACTIONS_LOG=str(actions), TEST_ACTIONS_COMPLETE="1",
                        XDG_STATE_HOME=str(self.directory / "local-state"))
        result, state = self.worker_loop(complete=True, activity=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        records = [json.loads(line) for line in actions.read_text().splitlines()]
        self.assertEqual([route for route, _ in records], [
            "/tasks/ticket-1/actions/runs", "/tasks/ticket-1/actions", "/tasks/ticket-1/actions",
            "complete", "/tasks/ticket-1/actions",
            "/tasks/ticket-2/actions/runs", "/tasks/ticket-2/actions", "/tasks/ticket-2/actions",
            "complete", "/tasks/ticket-2/actions",
        ])
        first, second = records[0][1], records[5][1]
        self.assertNotEqual(first["run_id"], second["run_id"])
        self.assertEqual(first["worktree_id"], second["worktree_id"])
        self.assertEqual(first["host"], "claude_code")
        for _, batch in (records[2], records[7]):
            (command,) = batch["events"]
            self.assertEqual(command["type"], "git_command")
            self.assertEqual(command["payload"]["operation"], "status")
        self.assertEqual(list(state.iterdir()), [])

    def test_immediate_stops_resistant_host_and_retains_binding_at_limit(self):
        events = self.directory / "worker-pids"
        self.env.update(TEST_POOL=str(events), TEST_INTERRUPT="1")
        state = self.directory / "build-pool/slot-1/loop"
        state.mkdir(parents=True, mode=0o700)
        result, _ = self.worker_loop(complete=True, state_dir=state, max_tickets=1)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.directory / "survivor").exists())
        self.assertEqual(len(list(state.glob("claim-*/binding.json"))), 1)
        self.assertEqual(self.deliveries(), [])

    def test_pool_update_between_claim_and_stop_restarts_after_delivery(self):
        events = self.directory / "worker-pids"
        self.env["TEST_POOL"] = str(events)
        state = self.directory / "native-pool/slot-1/loop"
        state.mkdir(parents=True, mode=0o700)
        result, _ = self.worker_loop(complete=True, state_dir=state)
        self.assertEqual(result.returncode, 0, result.stderr)
        first, second = [line.split() for line in events.read_text().splitlines()]
        self.assertEqual([first[0], second[0]], ["ticket-1", "ticket-2"])
        self.assertNotEqual(first[1], second[1])
        self.assertFalse(list(state.glob("claim-*")))
        self.assertEqual(len(self.deliveries()), 2)

    def test_worker_loop_opens_credentials_once_before_claim_and_all_hooks(self):
        self.env["TEST_REQUIRE_SESSION"] = "1"
        result, _ = self.worker_loop(complete=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.directory / "session.log").read_text().splitlines(), ["start"])

    def test_launcher_reuses_verified_session_and_refuses_stale_session(self):
        self.env["TIXOLOGY_SESSION_SOCKET"] = "/unused/test-socket"
        self.env["TIXOLOGY_SESSION_CAPABILITY"] = "fixture"
        args = [sys.executable, HOOK.with_name("agent-launch.py"), "--", sys.executable,
                "-c", "print('host started')"]
        for active in ("0", "1"):
            with self.subTest(active=active):
                result = subprocess.run(args, env={**self.env, "TEST_SESSION_ACTIVE": active},
                                        cwd=self.directory, capture_output=True, text=True)
                self.assertEqual(result.returncode == 0, active == "1", result.stderr)
                self.assertEqual("host started" in result.stdout, active == "1")
                self.assertFalse((self.directory / "session.log").exists())

    def test_internal_or_partial_session_cannot_start_host(self):
        launcher = HOOK.with_name("agent-launch.py")
        for args, extra in [
            (["--in-session"], {}), (["--attached-host"], {}),
            ([], {"TIXOLOGY_SESSION_SOCKET": "/partial", "TEST_SESSION_ACTIVE": "1"}),
        ]:
            with self.subTest(args=args, extra=extra):
                host = [sys.executable, "-c", "print('host started')"]
                command = [*args, *([] if args == ["--attached-host"] else ["--"]), *host]
                result = subprocess.run([sys.executable, launcher, *command], cwd=self.directory,
                                        env={**self.env, **extra}, capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(b"host started", result.stdout)
                self.assertFalse(self.lifecycle_log.exists())

    def test_failed_session_preflight_does_not_start_host(self):
        self.env["TEST_SESSION_FAILURE"] = "1"
        result = subprocess.run(
            [sys.executable, HOOK.with_name("agent-launch.py"), "--", sys.executable, "-c",
             "print('host started')"], env=self.env, cwd=self.directory, capture_output=True,
        )
        self.assertEqual(result.returncode, 42)
        self.assertNotIn(b"host started", result.stdout)
        self.assertFalse(self.lifecycle_log.exists())

    def test_worker_loop_waits_for_accepted_completion_then_launches_a_fresh_host(self):
        self.env.pop("TIXOLOGY_PROFILE")
        self.env["TEST_WORKSPACE"] = self.workspace()
        result, state_dir = self.worker_loop(complete=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        payloads = [payload for _, payload in self.deliveries()]
        self.assertEqual([(p["ticket"], p["state"], p["comment"]) for p in payloads], [
            ("ticket-1", "completed", "Verified fixture."), ("ticket-2", "completed", "Verified fixture."),
        ])
        self.assertNotEqual(payloads[0]["turn_id"], payloads[1]["turn_id"])
        self.assertEqual(list(state_dir.iterdir()), [])

    def test_detached_checkpoint_contains_only_exact_head_and_can_be_imported(self):
        sys.path.insert(0, str(HOOK.parent))
        from detached_handoff import checkpoint

        work = self.directory / "artifact"
        shared = self.directory / "shared:objects"
        archive = self.directory / "archive"
        target = self.directory / "reviewer"
        for directory in (shared, target):
            directory.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=directory, check=True)
        archive.mkdir(mode=0o700)
        identity = ["git", "-c", "commit.gpgsign=false", "-c", "user.name=Fixture",
                    "-c", "user.email=fixture@example.invalid"]
        subprocess.run([*identity, "commit", "--allow-empty", "-qm", "base"], cwd=shared, check=True)
        base = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=shared, text=True).strip()
        subprocess.run(["git", "worktree", "add", "--quiet", "--detach", str(work)],
                       cwd=shared, check=True)
        contents = hashlib.shake_256(b"exact reviewed change").digest(4096)
        (work / "tracked").write_bytes(contents)
        subprocess.run(["git", "add", "tracked"], cwd=work, check=True)
        subprocess.run([*identity, "commit", "-qm", "checkpoint"], cwd=work, check=True)
        head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=work, text=True).strip()
        binding = {"ticket": "t", "generation": "a" * 64}
        generation = archive / "t" / binding["generation"]
        shared_refs = shared / ".git/refs"
        original_mode = shared_refs.stat().st_mode & 0o777
        shared_refs.chmod(0o555)
        try:
            if os.geteuid() != 0:
                denied = subprocess.run(["git", "update-ref", "refs/tixology/fixture", head],
                                        cwd=work, capture_output=True)
                self.assertNotEqual(denied.returncode, 0)
            with self.assertRaisesRegex(ValueError, "within its limit"):
                checkpoint(archive, work, binding, head, limit=1024)
            self.assertEqual(list(generation.iterdir()), [])
            locator = checkpoint(archive, work, binding, head)
        finally:
            shared_refs.chmod(original_mode)
        bundle = generation / f"{head}.bundle"
        self.assertEqual(list(generation.iterdir()), [bundle])
        self.assertFalse((shared_refs / "tixology").exists())
        self.assertEqual(bundle.stat().st_mode & 0o777, 0o600)
        self.assertIn(str(bundle), locator)
        self.assertIn(hashlib.sha256(bundle.read_bytes()).hexdigest(), locator)
        refs = subprocess.check_output(["git", "bundle", "list-heads", str(bundle)], text=True)
        self.assertEqual([line.split()[0] for line in refs.splitlines()], [head])
        subprocess.run(["git", "bundle", "unbundle", str(bundle)], cwd=target, check=True, capture_output=True)
        self.assertEqual(subprocess.check_output(["git", "show", f"{head}:tracked"], cwd=target), contents)
        self.assertEqual(subprocess.check_output(["git", "rev-parse", f"{head}^"], cwd=target,
                                                 text=True).strip(), base)
        self.assertEqual(checkpoint(archive, work, binding, head), locator)
        content = bundle.read_bytes()
        bundle.write_bytes(content[:-12])
        with self.assertRaisesRegex(ValueError, "could not create or verify"):
            checkpoint(archive, work, binding, head)
        bundle.write_bytes(content)
        unsafe = generation / "unsafe"
        bundle.rename(unsafe)
        bundle.symlink_to(unsafe)
        with self.assertRaisesRegex(ValueError, "bundle is unsafe"):
            checkpoint(archive, work, binding, head)
        bundle.unlink()
        unsafe.rename(bundle)
        bundle.chmod(0o644)
        with self.assertRaisesRegex(ValueError, "bundle is unsafe"):
            checkpoint(archive, work, binding, head)
        bundle.chmod(0o600)
        (work / "uncommitted").write_text("excluded private work")
        with self.assertRaisesRegex(ValueError, "clean"):
            checkpoint(archive, work, binding, head)

    def detached_handoff(self, mode="review"):
        self.env.update(TEST_DETACHED_HANDOFF=mode, TEST_ACTIONS_LOG=str(self.directory / "actions.jsonl"),
                        XDG_STATE_HOME=str(self.directory / "local-state"))

    def test_worker_loop_waits_for_detached_release_then_starts_fresh_successor(self):
        self.detached_handoff()
        result, _ = self.worker_loop(complete=True, activity=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        messages = [p for _, p in self.deliveries()]
        self.assertEqual([row["ticket"] for row in messages], ["ticket-1", "ticket-1", "ticket-2"])
        stop, release, next_turn = messages
        self.assertNotIn("state", stop)
        self.assertEqual(release["protocol"], "detached-review-v1")
        self.assertEqual(release["action"], "submit")
        self.assertEqual(next_turn["state"], "completed")

    def test_supervised_review_ready_prepares_negotiated_handoff(self):
        self.detached_handoff("alias")
        result, _ = self.worker_loop(complete=True, activity=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([p.get("action") for _, p in self.deliveries()], [None, "submit", None])

    def test_worker_loop_accepts_exact_hold_after_lost_response(self):
        self.detached_handoff("hold")
        self.env["TEST_HANDOFF_LOST_RESPONSE"] = "1"
        result, _ = self.worker_loop(complete=True, activity=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        stop, release, replay, next_turn = [payload for _, payload in self.deliveries()]
        self.assertEqual(release, replay)
        self.assertEqual(release["action"], "hold")
        self.assertEqual(release["next_owner"], "a" * 64)
        self.assertEqual(next_turn["ticket"], "ticket-2")

    def test_clean_exit_without_successor_recovers_same_claim_and_replays_hold(self):
        self.detached_handoff("hold")
        self.env["TEST_HOLD_WITHOUT_SUCCESSOR"] = "1"
        first, directory = self.worker_loop(complete=False, activity=True)
        self.assertNotEqual(first.returncode, 0)
        [exit_path] = directory.glob("claim-*/binding.json.exit.json")
        exit_record = json.loads(exit_path.read_text())
        self.assertEqual(exit_record["state"], "review_required")
        self.assertEqual(exit_record["exit_status"], 0)
        previous_turns = [payload for _, payload in self.deliveries()]
        self.assertEqual([turn.get("action") for turn in previous_turns], [None])
        receipt_path = self.binary_log.with_suffix(".release")
        self.assertFalse(receipt_path.exists())

        self.env.pop("TEST_HOLD_WITHOUT_SUCCESSOR")
        self.env.update(TEST_RESUME_FIRST="1", TEST_HANDOFF_LOST_RESPONSE="1",
                        TEST_HOLD_NEXT_OWNER="c" * 64)
        recovered, _ = self.worker_loop(complete=False, activity=True, state_dir=directory,
                                        max_tickets=1)
        self.assertEqual(recovered.returncode, 0, recovered.stderr)
        first_stop, second_stop, hold, replay = [payload for _, payload in self.deliveries()]
        self.assertNotEqual(first_stop["turn_id"], second_stop["turn_id"])
        self.assertEqual(hold, replay)
        binding = exit_record["binding"]
        self.assertEqual((hold["ticket"], hold["claim"], hold["generation"]),
                         (binding["ticket"], binding["claim"], binding["generation"]))
        self.assertEqual((hold["action"], hold["revision"], hold["next_owner"]),
                         ("hold", 1, "c" * 64))
        receipt = json.loads(receipt_path.read_text())
        self.assertEqual((receipt["state"], receipt["operation_id"], receipt["next_owner"]),
                         ("held", hold["operation_id"], hold["next_owner"]))
        archived = exit_path.parent.with_name(exit_path.parent.name.replace("claim-", "acknowledged-", 1))
        self.assertEqual(list(directory.iterdir()), [archived])
        self.assertEqual(json.loads((archived / exit_path.name).read_text()), exit_record)

    def test_evidence_only_exit_retains_claim_until_coordinator_hold(self):
        self.detached_handoff("hold")
        self.env.update(TEST_HOLD_WITHOUT_SUCCESSOR="1", TEST_EXTERNAL_GATE_EVIDENCE="1")
        first, directory = self.worker_loop(complete=False, activity=True)
        self.assertNotEqual(first.returncode, 0, first.stderr)
        [exit_path] = directory.glob("claim-*/binding.json.exit.json")
        exit_record = json.loads(exit_path.read_text())
        self.assertEqual((exit_record["state"], exit_record["exit_status"]),
                         ("review_required", 0))
        evidence, stop = [turn for _, turn in self.deliveries()]
        self.assertEqual((evidence["ticket"], evidence["state"], evidence["comment"]),
                         ("ticket-1", "in_progress", "External CI check is pending."))
        self.assertIsNone(stop.get("state"))
        receipt_path = self.binary_log.with_suffix(".release")
        self.assertFalse(receipt_path.exists())

        self.env.pop("TEST_HOLD_WITHOUT_SUCCESSOR")
        self.env.pop("TEST_EXTERNAL_GATE_EVIDENCE")
        self.env.update(TEST_RESUME_FIRST="1", TEST_HOLD_NEXT_OWNER="c" * 64)
        recovered, _ = self.worker_loop(complete=True, activity=True, state_dir=directory,
                                        max_tickets=2)
        self.assertEqual(recovered.returncode, 0, recovered.stderr)
        turns = [turn for _, turn in self.deliveries()]
        self.assertEqual(turns[:2], [evidence, stop])
        resumed_stop, hold, successor = turns[2:]
        self.assertEqual(resumed_stop["ticket"], "ticket-1")
        self.assertIsNone(resumed_stop.get("state"))
        self.assertEqual((hold["ticket"], hold["claim"], hold["generation"]),
                         tuple(exit_record["binding"][key] for key in ("ticket", "claim", "generation")))
        receipt = json.loads(receipt_path.read_text())
        self.assertEqual(
            (receipt["state"], receipt["task_id"], receipt["claim_id"], receipt["generation"],
             receipt["revision"], receipt["operation_id"], receipt["next_owner"]),
            ("held", hold["ticket"], hold["claim"], hold["generation"], 1, hold["operation_id"], "c" * 64),
        )
        self.assertEqual((successor["ticket"], successor["state"]), ("ticket-3", "completed"))
        archived = exit_path.parent.with_name(exit_path.parent.name.replace("claim-", "acknowledged-", 1))
        self.assertEqual(list(directory.iterdir()), [archived])
        self.assertEqual(json.loads((archived / exit_path.name).read_text()), exit_record)

    def test_worker_loop_recovers_accepted_release_after_supervisor_death(self):
        self.detached_handoff()
        self.env["TEST_HANDOFF_KILL_PARENT"] = "1"
        failed, directory = self.worker_loop(complete=True, activity=True)
        self.assertNotEqual(failed.returncode, 0)
        self.assertEqual(len(list(directory.glob("claim-*/binding.json"))), 1)
        self.assertEqual([p["ticket"] for _, p in self.deliveries()], ["ticket-1", "ticket-1"])
        self.env.pop("TEST_HANDOFF_KILL_PARENT")
        restarted, _ = self.worker_loop(complete=True, activity=True, state_dir=directory, max_tickets=1)
        self.assertEqual(restarted.returncode, 0, restarted.stderr)
        self.assertEqual([p["ticket"] for _, p in self.deliveries()], ["ticket-1", "ticket-1", "ticket-1", "ticket-2"])
        first, replay = [p for _, p in self.deliveries() if p.get("protocol")]
        self.assertEqual(first, replay)
        self.assertFalse(list(directory.iterdir()))

    def test_remote_receipt_alone_does_not_unlock_successor(self):
        self.detached_handoff()
        self.env["TEST_HANDOFF_NO_RETIREMENT"] = "1"
        result, directory = self.worker_loop(complete=True, activity=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("local lease retirement is still pending", result.stderr)
        self.assertEqual(len(list(directory.glob("claim-*/binding.json"))), 1)
        self.assertFalse(any(p["ticket"] != "ticket-1" for _, p in self.deliveries()))

    def test_downgraded_cli_retains_pending_handoff_until_bridge_available(self):
        self.detached_handoff()
        self.env["TEST_HANDOFF_KILL_PARENT"] = "1"
        first, directory = self.worker_loop(complete=True, activity=True)
        self.assertNotEqual(first.returncode, 0)
        self.env.pop("TEST_HANDOFF_KILL_PARENT")
        self.env["TEST_STOCK_HANDOFF_CLI"] = "1"
        previous_deliveries = self.deliveries()
        blocked, _ = self.worker_loop(complete=True, activity=True, state_dir=directory, max_tickets=1)
        self.assertNotEqual(blocked.returncode, 0)
        self.assertIn("CLI with detached-review-v1 support", blocked.stderr)
        self.assertEqual(self.deliveries(), previous_deliveries)
        self.assertEqual(len(list(directory.glob("claim-*/binding.json"))), 1)

    def test_new_service_does_not_enable_detach_with_stock_cli(self):
        self.detached_handoff()
        self.env["TEST_STOCK_HANDOFF_CLI"] = "1"
        result, directory = self.worker_loop(complete=True, activity=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(any(p.get("protocol") for _, p in self.deliveries()))
        self.assertEqual(len(list(directory.glob("claim-*/binding.json"))), 1)

    def test_definitive_stale_handoff_is_quarantined_before_any_successor(self):
        self.detached_handoff()
        self.env.update(TEST_HANDOFF_CONFLICT="1", TEST_HANDOFF_STALE_GENERATION="1")
        result, directory = self.worker_loop(complete=True, activity=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("quarantined", result.stderr)
        self.assertEqual(len(list(directory.glob("stale-*/binding.json"))), 1)
        self.assertFalse(list(directory.glob("claim-*/binding.json")))
        self.assertFalse(any(p["ticket"] != "ticket-1" for _, p in self.deliveries()))
        self.env.pop("TEST_HANDOFF_CONFLICT")
        restarted, _ = self.worker_loop(complete=True, activity=True, state_dir=directory, max_tickets=1)
        self.assertEqual(restarted.returncode, 0, restarted.stderr)
        self.assertEqual(self.deliveries()[-1][1]["ticket"], "ticket-2")
        self.assertEqual(len(list(directory.glob("stale-*/binding.json"))), 1)

    def test_ambiguous_conflict_retains_armed_intent_and_blocks_restart(self):
        self.detached_handoff()
        self.env.update(TEST_HANDOFF_CONFLICT="1", TEST_HANDOFF_STALE_GENERATION="1",
                        TEST_HANDOFF_STALE_EFFECT="1")
        result, directory = self.worker_loop(complete=True, activity=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(list(directory.glob("stale-*")))
        restarted, _ = self.worker_loop(complete=True, activity=True, state_dir=directory, max_tickets=1)
        self.assertNotEqual(restarted.returncode, 0)
        self.assertFalse(any(p["ticket"] != "ticket-1" for _, p in self.deliveries()))
        self.assertEqual(len(list(directory.glob("claim-*/binding.json"))), 1)

    def rejected_review_recovery(self, plugin=None):
        self.detached_handoff()
        old_head = "d" * 40
        self.env.update(TEST_CLAIM_REVISION="2", TEST_RECOVERY_HEAD=old_head, TEST_RECOVERY_REJECTED=old_head)
        failed, pool = self.worker_loop(complete=False, activity=True, plugin=plugin)
        self.assertNotEqual(failed.returncode, 0)
        [binding] = pool.glob("claim-*/binding.json")
        with closing(sqlite3.connect(binding.with_suffix(".json.sqlite3"))) as db:
            original, armed = db.execute("SELECT payload, armed FROM handoff").fetchone()
        self.assertEqual(armed, 1)
        old = json.loads(original)
        new_head = "e" * 40
        self.env.update(TEST_RECOVERY_REVISION="3", TEST_RECOVERY_HEAD=new_head, TEST_BOUND_CLAIM_READ="1")
        return pool, binding, original, ("--recover-review-handoff", old["operation_id"], "3", new_head)

    def test_worker_recovers_rejected_armed_review_after_upgrade_and_host_crash(self):
        previous = os.environ.get("TIX_QA_PREVIOUS_AGENT_TURN")
        previous = Path(previous) if previous else None
        pool, binding, original, recovery = self.rejected_review_recovery(previous)
        replay, _ = self.worker_loop(complete=False, activity=True, state_dir=pool, plugin=previous)
        self.assertIn("the service did not acknowledge detached handoff", replay.stderr)
        self.assertEqual(self.deliveries()[-1][1], json.loads(original))
        self.env["TEST_CLI_NAME"] = "tixology"
        failed, _ = self.worker_loop(complete=False, activity=True, state_dir=pool,
                                     recovery=recovery, death="after-stop")
        self.assertIn("agent host failed", failed.stderr)
        with closing(sqlite3.connect(binding.with_suffix(".json.sqlite3"))) as db:
            self.assertEqual(db.execute("SELECT payload, armed FROM handoff").fetchone(), (original, 1))
        self.env["TEST_HANDOFF_KILL_PARENT"] = "1"
        interrupted, _ = self.worker_loop(complete=False, activity=True, state_dir=pool, recovery=recovery)
        self.assertNotEqual(interrupted.returncode, 0)
        self.env.pop("TEST_HANDOFF_KILL_PARENT")
        self.env.pop("TEST_RECOVERY_REVISION")
        restarted, _ = self.worker_loop(complete=True, activity=True, state_dir=pool, max_tickets=1)
        self.assertEqual(restarted.returncode, 0, restarted.stderr)
        old = json.loads(original)
        released = [row for _, row in self.deliveries() if row.get("artifact_head") == recovery[-1]]
        self.assertEqual(len(released), 2)
        self.assertEqual(released[0], released[1])
        self.assertEqual((released[0]["claim"], released[0]["generation"]), (old["claim"], old["generation"]))
        self.assertEqual(released[0]["revision"], 3)
        [audit] = pool.glob("*/recovery-*.json")
        record = json.loads(audit.read_text())
        self.assertEqual(record["original"], old)
        self.assertEqual(record["replacement"], released[0])
        self.assertEqual(record["proof"]["proposal_generation"], old["generation"])
        self.assertEqual((record["proof"]["rejection_status"], record["proof"]["receipt_status"]), (409, 404))

    def test_worker_recovery_refuses_ambiguous_results_or_wrong_acknowledgment(self):
        pool, binding, original, recovery = self.rejected_review_recovery()
        for flag in ("TEST_RECOVERY_UNKNOWN", "TEST_RECOVERY_READBACK_FAILED", "TEST_RECOVERY_NO_ACK",
                     "TEST_RECOVERY_PENDING", "TEST_HANDOFF_STALE_GENERATION", "TEST_AUTHORIZED_HEAD"):
            with self.subTest(flag=flag):
                self.env[flag] = "1"
                stopped, _ = self.worker_loop(complete=False, activity=True, state_dir=pool, recovery=recovery)
                self.env.pop(flag)
                self.assertNotEqual(stopped.returncode, 0)
                self.assertNotIn("unrecognized arguments", stopped.stderr)
                with closing(sqlite3.connect(binding.with_suffix(".json.sqlite3"))) as db:
                    self.assertEqual(db.execute("SELECT payload, armed FROM handoff").fetchone(), (original, 1))
                self.assertFalse(list(pool.glob("*/recovery-*.json")))
        self.assertFalse(any(row.get("artifact_head") == recovery[-1] for _, row in self.deliveries()))

    def test_worker_recovery_requires_different_selected_head_and_matching_preparation(self):
        pool, binding, original, recovery = self.rejected_review_recovery()
        same_head = (*recovery[:-1], json.loads(original)["artifact_head"])
        stopped, _ = self.worker_loop(complete=False, activity=True, state_dir=pool, recovery=same_head)
        self.assertIn("newer revision and a different review head", stopped.stderr)
        self.env.update(TEST_AUTHORIZED_HEAD=recovery[-1], TEST_RECOVERY_HEAD="f" * 40)
        stopped, _ = self.worker_loop(complete=False, activity=True, state_dir=pool, recovery=recovery)
        self.assertIn("prepare the exact authorized replacement review head", stopped.stderr)
        with closing(sqlite3.connect(binding.with_suffix(".json.sqlite3"))) as db:
            self.assertEqual(db.execute("SELECT payload, armed FROM handoff").fetchone(), (original, 1))

    def test_worker_recovery_requires_a_stop_from_its_fresh_host(self):
        pool, binding, original, recovery = self.rejected_review_recovery()
        for flag in ("TEST_RECOVERY_NO_STOP", "TEST_RECOVERY_STOP_BEFORE_PREPARE"):
            with self.subTest(flag=flag):
                self.env[flag] = "1"
                stopped, _ = self.worker_loop(complete=False, activity=True, state_dir=pool, recovery=recovery)
                self.env.pop(flag)
                self.assertIn("review recovery requires a new acknowledged informational Stop", stopped.stderr)
                with closing(sqlite3.connect(binding.with_suffix(".json.sqlite3"))) as db:
                    self.assertEqual(db.execute("SELECT payload, armed FROM handoff").fetchone(), (original, 1))

    def test_worker_recovery_leaves_accepted_original_receipt_for_normal_replay(self):
        pool, binding, original, recovery = self.rejected_review_recovery()
        old = json.loads(original)
        receipt = dict(released=True, task_id=old["ticket"], claim_id=old["claim"],
                       generation=old["generation"], revision=old["revision"],
                       operation_id=old["operation_id"], owner="a" * 64,
                       artifact_head=old["artifact_head"], next_owner=None, state="awaiting_review")
        self.binary_log.with_suffix(".release").write_text(json.dumps(receipt))
        previous = self.deliveries()
        blocked, _ = self.worker_loop(complete=False, activity=True, state_dir=pool, recovery=recovery)
        self.assertNotEqual(blocked.returncode, 0)
        self.assertIn("receipt must be definitively absent", blocked.stderr)
        self.assertEqual(self.deliveries(), previous)
        with closing(sqlite3.connect(binding.with_suffix(".json.sqlite3"))) as db:
            self.assertEqual(db.execute("SELECT payload, armed FROM handoff").fetchone(), (original, 1))

    def test_worker_loop_never_releases_after_prepared_host_crash(self):
        self.detached_handoff()
        result, directory = self.worker_loop(complete=True, activity=True, death="after-stop")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(len(list(directory.glob("claim-*/binding.json"))), 1)
        self.assertFalse(any(p.get("protocol") for _, p in self.deliveries()))

    def test_worker_loop_restarts_same_claim_after_crash_before_release(self):
        self.detached_handoff()
        first, directory = self.worker_loop(complete=True, activity=True, death="after-stop")
        self.assertNotEqual(first.returncode, 0)
        self.assertFalse(any(p.get("protocol") for _, p in self.deliveries()))
        self.env["TEST_RESUME_FIRST"] = "1"
        second, _ = self.worker_loop(complete=True, activity=True, state_dir=directory, max_tickets=1)
        self.assertEqual(second.returncode, 0, second.stderr)
        messages = [p for _, p in self.deliveries()]
        self.assertEqual([p["ticket"] for p in messages], ["ticket-1"] * 3)
        first_stop, second_stop, release = messages
        self.assertEqual(first_stop["claim"], release["claim"])
        self.assertNotEqual(first_stop["turn_id"], second_stop["turn_id"])
        self.assertEqual(release["generation"], "b" * 64)

    def test_worker_loop_recovers_stale_running_marker_after_supervisor_and_host_death(self):
        self.detached_handoff()
        first, directory = self.worker_loop(complete=True, activity=True, death="host-and-supervisor")
        self.assertNotEqual(first.returncode, 0)
        [binding] = directory.glob("claim-*/binding.json")
        marker = json.loads(binding.with_suffix(".json.exit.json").read_text())
        self.assertEqual(marker["state"], "running", first.stderr)
        self.assertNotIn("exit_status", marker)
        [(_, original_stop)] = self.deliveries()

        self.env["TEST_RESUME_FIRST"] = "1"
        resumed, _ = self.worker_loop(complete=True, activity=True, state_dir=directory, max_tickets=1)
        self.assertEqual(resumed.returncode, 0, resumed.stderr)
        self.assertFalse(list(directory.glob("claim-*/binding.json")))

        del self.env["TEST_RESUME_FIRST"]
        successor, _ = self.worker_loop(complete=True, activity=True, state_dir=directory, max_tickets=1)
        self.assertEqual(successor.returncode, 0, successor.stderr)
        _, recovered_stop, release, successor_stop = [p for _, p in self.deliveries()]
        self.assertEqual(release["action"], "submit")
        self.assertEqual(release["generation"], marker["binding"]["generation"])
        self.assertEqual(release["claim"], original_stop["claim"])
        self.assertEqual(release["claim"], recovered_stop["claim"])
        self.assertNotEqual(original_stop["turn_id"], recovered_stop["turn_id"])
        self.assertNotEqual(successor_stop["ticket"], release["ticket"])
        self.assertEqual(successor_stop["state"], "completed")

    def select_identity_pointer(self):
        pointer = self.directory / "approved-identity.json"
        pointer.write_text(json.dumps({
            "profile": "broker", "public_key": self.env.get("TEST_BROKER_KEY", "a" * 64),
        }))
        self.env.pop("TIXOLOGY_PROFILE")
        self.env.update(TIXOLOGY_IDENTITY_FILE=str(pointer), TEST_SIGNED_STOP_RECEIPTS="1")
        return pointer

    def archived_pointer_transition(self):
        self.detached_handoff("hold")
        first, directory = self.worker_loop(complete=True, activity=True, death="after-stop")
        self.assertNotEqual(first.returncode, 0)
        original = next(directory.glob("claim-*/binding.json.sqlite3"))
        before = original.read_bytes()
        self.select_identity_pointer()
        self.env["TEST_RESUME_FIRST"] = "1"
        second, _ = self.worker_loop(complete=True, activity=True, state_dir=directory, max_tickets=1)
        self.assertEqual(second.returncode, 0, second.stderr)
        archive = original.parent.with_name(original.parent.name.replace("claim-", "acknowledged-", 1))
        self.assertEqual((archive / original.name).read_bytes(), before)
        first_stop, second_stop, release = self.deliveries()
        self.assertEqual([first_stop[0], second_stop[0], release[0]], ["fixture", "broker", "broker"])
        self.assertEqual(release[1]["action"], "hold")
        return archive, release[1]

    def test_worker_loop_reconciles_retained_profile_outbox_after_pointer_restart(self):
        self.archived_pointer_transition()

    def test_worker_loop_refuses_changed_retained_binding_after_pointer_restart(self):
        self.detached_handoff("hold")
        first, directory = self.worker_loop(complete=True, activity=True, death="after-stop")
        self.assertNotEqual(first.returncode, 0)
        previous = next(directory.glob("claim-*/binding.json"))
        previous.write_text(json.dumps({**json.loads(previous.read_text()), "generation": "f" * 64}))
        self.select_identity_pointer()
        self.env["TEST_RESUME_FIRST"] = "1"
        second, _ = self.worker_loop(complete=True, activity=True, state_dir=directory, max_tickets=1)
        self.assertNotEqual(second.returncode, 0)
        self.assertIn("retained binding changed for the current claim", second.stderr)
        self.assertTrue(previous.is_file())
        self.assertFalse(any(message.get("protocol") for _, message in self.deliveries()))

    def test_supervisor_status_reconciles_only_exact_accepted_profile_rows(self):
        binding = dict(project="p", ticket="t", claim="c", origin="https://example.invalid",
                       signer="a" * 64, generation="b" * 64)
        self.binding.write_text(json.dumps(binding))
        self.assertEqual(self.invoke().returncode, 0)
        self.assertEqual(self.invoke(dict(self.codex, turn_id="second")).returncode, 0)
        self.env.update(TEST_SESSION_ACTIVE="1", TIXOLOGY_SESSION_CAPABILITY="fake")
        pointer = self.select_identity_pointer()
        journal = self.binding.with_suffix(".json.sqlite3")
        before = journal.read_bytes()
        status = self.invoke(mode="status")
        self.assertEqual(status.returncode, 0, status.stderr)
        self.assertEqual(json.loads(status.stdout), [
            dict(turn_id="codex:codex-turn-1", state=None, delivery="accepted"),
            dict(turn_id="codex:second", state=None, delivery="accepted"),
        ])
        for overrides in (
            {"TEST_SESSION_ACTIVE": "0"},
            {"TEST_BROKER_KEY": "f" * 64},
            {"TEST_HANDOFF_STALE_GENERATION": "1"},
            {"TEST_INTAKE_WRONG_CLAIM": "1"},
            {"TEST_RECEIPT_COMMENT": "changed content"},
            {"TIXOLOGY_ORIGIN": "https://other.invalid"},
            {"TIXOLOGY_PROJECT": "other"},
        ):
            with self.subTest(overrides=overrides):
                self.assertNotEqual(self.invoke(mode="status", **overrides).returncode, 0)
        for field in ("kind", "task_id", "claim_id", "owner", "turn_id", "state"):
            with self.subTest(receipt_field=field):
                self.assertNotEqual(self.invoke(mode="status", TEST_RECEIPT_FIELD=field).returncode, 0)
        for field, value in (("claim", "other"), ("ticket", "other"), ("project", "other"),
                             ("generation", "f" * 64), ("signer", "f" * 64)):
            with self.subTest(field=field):
                self.binding.write_text(json.dumps({**binding, field: value}))
                self.assertNotEqual(self.invoke(mode="status").returncode, 0)
        self.binding.write_text(json.dumps(binding))
        pointer.write_text(json.dumps({"profile": "broker", "public_key": "f" * 64}))
        self.assertNotEqual(self.invoke(mode="status").returncode, 0)
        pointer.write_text(json.dumps({"profile": "broker", "public_key": "a" * 64}))
        self.assertNotEqual(self.invoke(mode="retry").returncode, 0)
        self.assertEqual(journal.read_bytes(), before)
        self.assertEqual(len(self.deliveries()), 2)
        for sql in ("UPDATE updates SET delivery='pending'", "UPDATE updates SET delivery='rejected'",
                    "UPDATE updates SET state='completed'", "INSERT INTO completion_request VALUES ('pending')"):
            with self.subTest(sql=sql):
                journal.write_bytes(before)
                with closing(sqlite3.connect(journal)) as database, database:
                    database.execute(sql)
                mutated = journal.read_bytes()
                self.assertNotEqual(self.invoke(mode="status").returncode, 0)
                self.assertEqual(journal.read_bytes(), mutated)

    def test_worker_loop_never_releases_after_action_flush_rejection(self):
        self.detached_handoff()
        self.env["TEST_HANDOFF_REJECT_FLUSH"] = "1"
        result, directory = self.worker_loop(complete=True, activity=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("requires acknowledged activity delivery", result.stderr)
        self.assertEqual(len(list(directory.glob("claim-*/binding.json"))), 1)
        self.assertFalse(any(p.get("protocol") for _, p in self.deliveries()))

    def test_worker_loop_never_dispatches_after_wrong_release_receipt(self):
        self.detached_handoff()
        self.env["TEST_HANDOFF_FALSE_RECEIPT"] = "1"
        result, directory = self.worker_loop(complete=True, activity=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does not acknowledge this exact lease release", result.stderr)
        self.assertEqual([p["ticket"] for _, p in self.deliveries()], ["ticket-1", "ticket-1"])
        self.assertEqual(len(list(directory.glob("claim-*/binding.json"))), 1)

    def test_worker_loop_keeps_claim_when_review_blocks_completion(self):
        for review_state in ("deferred", "pre_merge"):
            with self.subTest(review_state=review_state):
                self.env["TEST_REVIEW_STATE"] = review_state
                claims = self.binary_log.with_suffix(".claims")
                claims.unlink(missing_ok=True)
                result, state = self.worker_loop(complete=True)
                self.assertNotEqual(result.returncode, 0)
                [binding] = state.glob("*/binding.json")
                self.assertEqual(json.loads(binding.read_text())["ticket"], "ticket-1")
                self.assertEqual(claims.read_text().splitlines(), [str(binding)])
                self.assertEqual(self.deliveries(), [])

    def test_worker_loop_stops_with_original_binding_if_turn_does_not_complete(self):
        result, state_dir = self.worker_loop(complete=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(len(self.deliveries()), 1)
        self.assertNotIn("state", self.deliveries()[0][1])
        retained = list(state_dir.glob("*/binding.json"))
        self.assertEqual(len(retained), 1)
        self.assertIn(str(retained[0]), result.stderr)
        self.assertEqual(json.loads(retained[0].read_text())["ticket"], "ticket-1")

    def assert_dead_host_retains_only_original_binding(self, boundary):
        result, state_dir = self.worker_loop(complete=True, death=boundary)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("agent host failed", result.stderr)
        [binding] = state_dir.glob("*/binding.json")
        self.assertIn(f"Retained binding {binding}", result.stderr)
        self.assertEqual(json.loads(binding.read_text())["ticket"], "ticket-1")
        receipt = json.loads(binding.with_suffix(".json.exit.json").read_text())
        self.assertEqual(receipt["exit_status"], 128 + signal.SIGKILL)
        self.assertEqual(receipt["binding"]["ticket"], "ticket-1")
        self.assertEqual(self.binary_log.with_suffix(".claims").read_text().splitlines(),
                         [str(binding)])
        return binding

    def test_worker_death_before_stop_keeps_claim_and_never_claims_successor(self):
        self.assert_dead_host_retains_only_original_binding("before-stop")
        self.assertEqual(self.deliveries(), [])

    def test_worker_death_after_stop_keeps_acknowledged_completion_without_replay(self):
        binding = self.assert_dead_host_retains_only_original_binding("after-stop")
        [delivery] = self.deliveries()
        self.assertEqual(delivery[1]["ticket"], "ticket-1")
        self.assertEqual(delivery[1]["state"], "completed")
        status = self.invoke(mode="status", TIXOLOGY_TURN_BINDING=str(binding))
        [row] = json.loads(status.stdout)
        self.assertEqual(row["delivery"], "accepted")
        retry = self.invoke(mode="retry", TIXOLOGY_TURN_BINDING=str(binding))
        self.assertEqual(retry.returncode, 0, retry.stderr)
        self.assertEqual(self.deliveries(), [delivery])

    def test_worker_loop_does_not_start_host_without_verified_intake(self):
        for fault in ("TEST_INTAKE_FAILED", "TEST_INTAKE_REPEAT", "TEST_INTAKE_WRONG_CLAIM", "TEST_INTAKE_OVERSIZED", "TEST_INTAKE_SCOPE_CHANGED"):
            with self.subTest(fault=fault):
                self.env[fault] = "1"
                result, state = self.worker_loop(complete=True)
                self.assertIn("intake", result.stderr)
                self.assertNotIn("agent host failed", result.stderr)
                self.assertEqual(self.deliveries(), [])
                [binding] = list(state.glob("*/binding.json"))
                self.assertIn(str(binding), result.stderr)
                self.assertFalse(binding.with_name("context.json").exists())
                binding.unlink()
                binding.parent.rmdir()
                state.rmdir()
                self.env.pop(fault)

    def test_worker_uses_claim_brief_without_followup_assignment_reads(self):
        path = self.directory / "signed-calls.jsonl"
        self.env.update(TEST_EXECUTION_BRIEF="1", TEST_EACH_CALL=str(path))
        result, state = self.worker_loop(complete=True, activity=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([row[1]["ticket"] for row in self.deliveries()], ["ticket-1", "ticket-2"])
        self.assertEqual(list(state.iterdir()), [])
        calls = [json.loads(line) for line in path.read_text().splitlines()]
        self.assertEqual([call[2] for call in calls if call[:2] == ["request", "GET"]],
                         ["/tasks/ticket-1/detached-review", "/tasks/ticket-2/detached-review"])
        self.assertEqual(calls.count(["claim-next", "--capabilities"]), 1)

    def test_worker_stops_after_one_rejected_brief_acquisition(self):
        self.env["TEST_EXECUTION_BRIEF"] = "1"
        for status in (409, 413):
            with self.subTest(status=status):
                self.env["TEST_BRIEF_HTTP_REFUSAL"] = str(status)
                result, state = self.worker_loop(complete=True, activity=True)
                self.assertIn(f"HTTP {status}", result.stderr)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.deliveries(), [])
                self.assertEqual(list(state.iterdir()), [])
                claims = self.binary_log.with_suffix(".claims")
                self.assertEqual(len(claims.read_text().splitlines()), 1)
                claims.unlink()

    def test_manual_brief_updates_same_session_and_refuses_reassigned_generation(self):
        self.env["TEST_EXECUTION_BRIEF"] = "1"
        self.generation_binding(claim="first")
        host = self.directory / "claude"
        host.write_text(f"""#!{sys.executable}
from pathlib import Path
import json, os, subprocess, sys
resumed = "--resume" in sys.argv
event = dict(hook_event_name="SessionStart", source="resume" if resumed else "startup",
             session_id="ab00abcd-1234-1234-1234-123412341234")
subprocess.run([sys.executable, {str(HOOK.with_name("intake-hook.py"))!r}],
               check=True, input=json.dumps(event), text=True)
prompt = Path(sys.argv[sys.argv.index("--append-system-prompt-file") + 1]).read_text()
assert prompt.count("REQUIRED_RULE") == prompt.count("REQUIRED_REFERENCE") == 1
assert ('"next_action":"resume"' if resumed else '"next_action":"start"') in prompt
assert "FIXTURE_LEASE_SECRET" not in prompt and "jq " not in prompt
print("host started")
""")
        host.chmod(0o700)
        command = [sys.executable, HOOK.with_name("agent-launch.py"), "--", host]
        def start(*options):
            return subprocess.run([*command, *options], env=self.env, cwd=self.directory,
                                  text=True, capture_output=True, timeout=20)
        first = start()
        self.assertEqual(first.returncode, 0, first.stderr)
        self.env["TEST_EXISTING_BRIEF_SESSION"] = "1"
        args = ("--resume", "ab00abcd-1234-1234-1234-123412341234")
        resumed = start(*args)
        self.assertEqual(resumed.returncode, 0, resumed.stderr)
        self.assertIn("host started", resumed.stdout)
        self.env["TEST_INVALID_BRIEF"] = "1"
        invalid = start(*args)
        self.assertIn("digest does not match", invalid.stderr)
        self.assertNotIn("host started", invalid.stdout)
        self.env.pop("TEST_INVALID_BRIEF")
        binding = json.loads(self.binding.read_text())
        binding["generation"] = "e" * 64
        self.binding.write_text(json.dumps(binding))
        reassigned = start(*args)
        self.assertIn("generation or revision changed", reassigned.stderr)
        self.assertNotIn("host started", reassigned.stdout)

    def test_manual_host_startup_receives_intake_and_only_resumes_the_same_claim(self):
        for host in ("codex", "claude", "agy"):
            with self.subTest(host=host):
                fixture = self.directory / host
                fixture.write_text(f"""#!{sys.executable}
import json, os, subprocess, sys
from pathlib import Path
host = Path(sys.argv[0]).name
session = "ab00abcd-1234-1234-1234-123412341234"
resumed = "resume" in sys.argv or "--resume" in sys.argv
if host == "agy":
    event = dict(hookEventName="SessionStart", conversationId=session)
else:
    event = dict(hook_event_name="SessionStart", session_id=session,
                 source="resume" if resumed else "startup")
raw = Path(os.environ["TIXOLOGY_CLAIM_CONTEXT"]).read_text()
assert all(marker not in raw for marker in ("FIXTURE_LEASE_SECRET", "STALE_GRAPH_ONLY", "PRIVATE_CATALOG"))
state = json.loads(raw)
assert state["context"]["rules"] == ["PINNED"]
assert state["intake"]["project_ontologies"][1]["turtle"].endswith("graph page 2")
response = subprocess.check_output([sys.executable, {str(HOOK.with_name("intake-hook.py"))!r}],
                                   text=True, input=json.dumps(event))
if host == "agy":
    context = json.loads(response)["injectSteps"][0]["ephemeralMessage"]
elif host == "claude":
    context = Path(sys.argv[sys.argv.index("--append-system-prompt-file") + 1]).read_text()
else:
    context = json.loads(response)["hookSpecificOutput"]["additionalContext"]
assert all(marker in context for marker in ("graph page 2", "Effective assignment", "pinned"))
assert all(marker not in context for marker in ("FIXTURE_LEASE_SECRET", "STALE_GRAPH_ONLY", "PRIVATE_CATALOG"))
print("host started")
""")
                fixture.chmod(0o700)
                self.generation_binding(claim="first")
                command = [sys.executable, HOOK.with_name("agent-launch.py"), "--", str(fixture)]
                def start(*options):
                    return subprocess.run([*command, *options], env=self.env, cwd=self.directory,
                                          text=True, capture_output=True)
                fresh = start()
                self.assertEqual(fresh.returncode, 0, fresh.stderr)
                session = "ab00abcd-1234-1234-1234-123412341234"
                args = ("resume", session) if host == "codex" else ("--resume", session)
                same = start(*args)
                self.assertEqual(same.returncode, 0, same.stderr)
                self.assertIn("host started", same.stdout)
                self.env["TEST_INTAKE_CHANGED"] = "1"
                changed = start(*args)
                self.env.pop("TEST_INTAKE_CHANGED")
                self.assertNotEqual(changed.returncode, 0)
                self.assertIn("context changed", changed.stderr)
                self.assertNotIn("host started", changed.stdout)
                self.generation_binding(ticket="different", claim="second")
                different = start(*args)
                self.assertNotEqual(different.returncode, 0)
                self.assertNotIn("host started", different.stdout)
                self.assertIn("belongs", different.stderr)
                if host == "agy":
                    alias = start("-conversation", session)
                    self.assertNotEqual(alias.returncode, 0)
                    self.assertIn("belongs", alias.stderr)
                if host == "claude":
                    combined = start("-pr", session)
                    self.assertNotEqual(combined.returncode, 0)
                    self.assertIn("separate", combined.stderr)

    def test_launcher_fails_when_intake_startup_hook_does_not_run(self):
        self.generation_binding()
        host = self.directory / "codex"
        host.write_text("#!/bin/sh\nexit 0\n")
        host.chmod(0o700)
        result = subprocess.run(
            [sys.executable, HOOK.with_name("agent-launch.py"), "--", host],
            env=self.env, cwd=self.directory, text=True, capture_output=True,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("intake startup hook did not run", result.stderr)

    def test_rejection_is_reported_and_never_retried(self):
        attempt = self.invoke(TEST_EXIT_STATUS="1")
        self.assertNotEqual(attempt.returncode, 0)
        self.assertIn("rejected", attempt.stderr)
        status = self.invoke(mode="status")
        self.assertEqual(json.loads(status.stdout), [{
            "turn_id": "codex:codex-turn-1", "state": None, "delivery": "rejected",
        }])
        self.assertEqual(self.invoke(mode="retry").returncode, 0)
        self.assertEqual(len(self.deliveries()), 1)

    def test_outbox_cannot_retry_for_different_profile_or_claim(self):
        self.invoke(TEST_EXIT_STATUS="3")
        retry = self.invoke(mode="retry", TIXOLOGY_PROFILE="different")
        self.assertNotEqual(retry.returncode, 0)
        self.binding.write_text(json.dumps({"project": "p", "ticket": "t", "claim": "another"}))
        retry = self.invoke(mode="retry")
        self.assertNotEqual(retry.returncode, 0)
        self.assertEqual(len(self.deliveries()), 1)

    def workspace(self, **changes):
        return json.dumps({
            "project": "p", "origin": "http://127.0.0.1:8787",
            "profile": "scoped-profile", "public_key": "a" * 64, **changes,
        })

    def codex_worker_fixture(
        self, options, probe_exit=None, bound_probe_exit=None, malformed=False,
        collide=False, hang=False, prompt="Fixture prompt", hook_failure=None,
    ):
        codex = self.directory / "codex"
        log = self.directory / "codex-probe.json"
        manifest = PLUGIN / "hooks/hooks.json"
        if hook_failure == "stale-plugin":
            stale = self.directory / "agent-turn-stale"
            (stale / "hooks").mkdir(parents=True)
            (stale / "plugin.json").write_text(json.dumps({"name": "agent-turn", "version": "0.12.0"}))
            (stale / "hooks/hooks.json").write_bytes(manifest.read_bytes())
            manifest = stale / "hooks/hooks.json"
        codex.write_text(
            f"#!{sys.executable}\n"
            "import json, os, pathlib, subprocess, sys, time\n"
            "if sys.argv[1] == 'app-server':\n"
            "    assert os.environ['TIXOLOGY_SESSION_CAPABILITY'] == 'fake'\n"
            f"    if {hang!r}: time.sleep(30)\n"
            f"    if {malformed!r}: print('[]', flush=True)\n"
            "    for line in sys.stdin:\n"
            "        request = json.loads(line)\n"
            f"        if {collide!r} and request.get('id') == 1:\n"
            "            print(json.dumps({'id': 1, 'method': 'unrelated/request'}), flush=True)\n"
            "        if request['method'] == 'command/exec':\n"
            f"            with pathlib.Path({str(log)!r}).open('a') as log: print(json.dumps([sys.argv[2:], request['params']['command']]), file=log)\n"
            f"            exit_code, bound_exit = {probe_exit!r}, {bound_probe_exit!r}\n"
            "            if os.environ.get('TIXOLOGY_TURN_BINDING') and bound_exit is not None:\n"
            "                exit_code = bound_exit\n"
            "            if exit_code is None:\n"
            "                exit_code = subprocess.run(request['params']['command']).returncode\n"
            "            result = {'exitCode': exit_code}\n"
            "        elif request['method'] == 'hooks/list':\n"
            f"            manifest = pathlib.Path({str(manifest)!r})\n"
            "            events = json.loads(manifest.read_text())['hooks']\n"
            f"            failure = {hook_failure!r}\n"
            "            if failure == 'bound-missing' and not os.environ.get('TIXOLOGY_TURN_BINDING'):\n"
            "                failure = None\n"
            "            hooks = [dict(source='plugin', pluginId='agent-turn@tixology', enabled=True,\n"
            "                          eventName=event, sourcePath=str(manifest),\n"
            "                          trustStatus='modified' if failure == 'modified' else 'trusted')\n"
            "                     for event, groups in events.items() for group in groups for _ in group['hooks']]\n"
            "            if failure in ('missing', 'bound-missing'): hooks = []\n"
            "            result = {'data': [dict(cwd=os.getcwd(), errors=[], hooks=hooks)]}\n"
            "        else: result = {}\n"
            "        if 'id' in request: print(json.dumps({'id': request['id'], 'result': result}), flush=True)\n"
            "    sys.exit(0)\n"
            f"pathlib.Path({str(log.with_suffix('.launch'))!r}).write_text(json.dumps(sys.argv[1:]))\n"
            "sys.exit(99)\n"
        )
        codex.chmod(0o700)
        state = Path(tempfile.mkdtemp(prefix="state-", dir=self.directory))
        result = subprocess.run(
            [sys.executable, HOOK.with_name("agent-launch.py"), "--loop", str(state),
             "--max-tickets", "1", "--", str(codex), "exec", *options,
             *([prompt] if prompt is not None else [])],
            env=self.env, cwd=self.directory, text=True, capture_output=True, timeout=22,
        )
        return result, state, log

    def test_codex_signing_probe_denial_never_claims_or_starts_host(self):
        result, state, log = self.codex_worker_fixture(
            ["-c", 'default_permissions="worker"'], probe_exit=2,
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("Signing preflight blocked", result.stderr)
        self.assertEqual(list(state.iterdir()), [])
        [(_, command)] = [json.loads(line) for line in log.read_text().splitlines()]
        self.assertEqual(command, [str(self.directory / "tix"), "session", "check"])

    def test_codex_hook_preflight_blocks_missing_or_modified_hooks_before_claim(self):
        for failure in ("missing", "modified"):
            with self.subTest(failure=failure):
                result, state, _ = self.codex_worker_fixture(
                    ["--ephemeral"], hook_failure=failure,
                )
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("Codex worker hooks are unavailable", result.stderr)
                self.assertEqual(list(state.iterdir()), [])

    def test_codex_hook_preflight_retains_binding_if_hooks_disappear(self):
        result, state, _ = self.codex_worker_fixture(
            ["--ephemeral"], hook_failure="bound-missing",
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("Codex worker hooks are unavailable", result.stderr)
        self.assertIn("Retained binding", result.stderr)
        self.assertEqual(len(list(state.glob("claim-*/binding.json"))), 1)

    def test_codex_hook_preflight_blocks_trusted_stale_plugin_with_same_manifest(self):
        result, state, _ = self.codex_worker_fixture(["--ephemeral"], hook_failure="stale-plugin")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("Codex worker hooks are unavailable", result.stderr)
        self.assertEqual(list(state.iterdir()), [])

    def test_codex_signing_probe_propagates_explicit_host_profile_and_config(self):
        result, state, log = self.codex_worker_fixture(
            ["-c", 'default_permissions="worker"', "-c", "permissions.worker.network.enabled=true"],
        )
        self.assertIn("agent host failed", result.stderr)
        self.assertEqual(len(list(state.iterdir())), 1)
        checks = [json.loads(line) for line in log.read_text().splitlines()]
        self.assertEqual(len(checks), 4)
        self.assertEqual(checks[3][1][-2:], ['read', 'ticket-1'])
        self.assertEqual(checks[1][1][-1], "ready")
        for args, _ in checks:
            self.assertIn('default_permissions="worker"', args)
            self.assertIn("permissions.worker.network.enabled=true", args)
            self.assertNotIn("Fixture prompt", args)
            self.assertNotIn("--allow-unix-socket", args)

    def test_codex_signing_probe_propagates_legacy_sandbox(self):
        result, state, log = self.codex_worker_fixture(["--sandbox", "workspace-write"])
        self.assertIn("agent host failed", result.stderr)
        self.assertEqual(len(list(state.iterdir())), 1)
        [args, _] = json.loads(log.read_text().splitlines()[0])
        self.assertIn('sandbox_mode="workspace-write"', args)

    def test_codex_signing_probe_retains_claim_if_bound_check_fails(self):
        result, state, log = self.codex_worker_fixture(["--sandbox", "workspace-write"], bound_probe_exit=2)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("Signing preflight blocked", result.stderr)
        self.assertIn("Retained binding", result.stderr)
        self.assertNotIn("agent host failed", result.stderr)
        [binding] = list(state.glob("*/binding.json"))
        self.assertEqual(json.loads(binding.read_text())["ticket"], "ticket-1")
        self.assertEqual(len(log.read_text().splitlines()), 3)

    def test_codex_signing_probe_blocks_ambiguous_host_options(self):
        result, state, log = self.codex_worker_fixture(["--profile", "secondary"])
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("Signing preflight blocked", result.stderr)
        self.assertEqual(list(state.iterdir()), [])
        self.assertFalse(log.exists())

    def test_codex_signing_probe_ignores_nonobject_output(self):
        result, _, log = self.codex_worker_fixture([], malformed=True)
        self.assertIn("agent host failed", result.stderr)
        self.assertEqual(len(log.read_text().splitlines()), 4)

    def test_codex_signing_probe_ignores_server_request_with_colliding_id(self):
        result, _, log = self.codex_worker_fixture([], collide=True)
        self.assertIn("agent host failed", result.stderr)
        self.assertEqual(len(log.read_text().splitlines()), 4)

    def test_codex_signing_probe_times_out_before_claim(self):
        result, state, log = self.codex_worker_fixture([], hang=True)
        self.assertIn("Codex probe timed out", result.stderr)
        self.assertEqual(list(state.iterdir()), [])
        self.assertFalse(log.exists())

    def test_codex_signing_probe_rechecks_signed_read_after_claim(self):
        self.env["TEST_SIGNED_READ_EXIT"] = "2"
        result, state, _ = self.codex_worker_fixture([])
        self.assertIn("signed ticket read failed in Codex", result.stderr)
        self.assertIn("Retained binding", result.stderr)
        self.assertEqual(len(list(state.glob("*/binding.json"))), 1)

    def test_codex_managed_prompt_and_sandbox_options(self):
        cases = (
            (["-"], None, "does not read a prompt from stdin"),
            ([], None, "read-only bound claim-next"),
            (["--", "-prompt"], None, "agent host failed"),
            (["resume", "--last"], None, "fresh local Codex exec"),
            (["--sandbox", "read-only", "--sandbox", "read-only"], "Fixture prompt", "single bounded"),
            (["-s", "danger-full-access"], "Fixture prompt", "single bounded"),
            (["--sandbox=read-only"], "Fixture prompt", "agent host failed"),
        )
        for options, prompt, expected in cases:
            with self.subTest(options=options, prompt=prompt):
                result, _, _ = self.codex_worker_fixture(options, prompt=prompt)
                self.assertIn(expected, result.stderr)

    def test_generic_codex_worker_launches_only_after_one_supervisor_claim(self):
        self.env["TEST_BOUND_CLAIM_READ"] = "1"
        result, state, log = self.codex_worker_fixture([], prompt=None)
        self.assertIn("agent host failed", result.stderr)  # Fixture host exits intentionally.
        self.assertEqual(json.loads(log.with_suffix(".launch").read_text()),
                         ["exec", "tix claim-next --wait"])
        self.assertEqual(len(self.binary_log.with_suffix(".claims").read_text().splitlines()), 1)
        [binding] = state.glob("*/binding.json")
        self.assertEqual(json.loads(binding.read_text())["ticket"], "ticket-1")

    def test_session_no_prompt_only_for_managed_macos_codex(self):
        with mock.patch.object(sys, "path", [str(HOOK.parent), *sys.path]):
            main = runpy.run_path(str(HOOK.with_name("agent-launch.py")))["main"]
        for platform, host, loop, expected in (
            ("darwin", "codex", True, True),
            ("linux", "codex", True, False),
            ("darwin", "claude", True, False),
            ("darwin", "codex", False, False),
        ):
            with self.subTest(platform=platform, host=host, loop=loop):
                options = ["--loop", str(self.directory)] if loop else []
                with (mock.patch.object(sys, "platform", platform),
                      mock.patch.dict(os.environ, self.env, clear=True),
                      mock.patch.object(os, "execv", side_effect=SystemExit) as execv):
                    with self.assertRaises(SystemExit):
                        main([*options, "--", host, "exec", "Fixture prompt"])
                session = execv.call_args.args[1]
                self.assertEqual(session[3:session.index("--")], ["--no-prompt"] if expected else [])

    def test_bound_worktree_launches_and_delivers_without_signer_environment(self):
        self.env.pop("TIXOLOGY_PROFILE")
        self.env["TEST_WORKSPACE"] = self.workspace()
        result = subprocess.run(
            [sys.executable, HOOK.with_name("agent-launch.py"), "--", sys.executable, HOOK, "stop"],
            env=self.env, cwd=self.directory, text=True, capture_output=True,
            input=json.dumps(self.codex),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.deliveries()[0][0], "scoped-profile")
        lifecycle = [json.loads(line)[0] for line in self.lifecycle_log.read_text().splitlines()]
        self.assertEqual(lifecycle, ["attach", "gc"])

    def test_launcher_rejects_an_unbound_workspace_without_an_explicit_signer(self):
        self.env.pop("TIXOLOGY_PROFILE")
        result = subprocess.run(
            [sys.executable, HOOK.with_name("agent-launch.py"), "--", sys.executable, "-c",
             "print('host started')"],
            env=self.env, cwd=self.directory, text=True, capture_output=True,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("host started", result.stdout)
        self.assertFalse(self.lifecycle_log.exists())

    def test_launcher_pins_worktree_when_host_changes_directory(self):
        other_workspace = self.directory / "other"
        other_workspace.mkdir()
        self.env.pop("TIXOLOGY_PROFILE")
        self.env["TEST_WORKSPACE"] = self.workspace()
        self.env["TEST_OTHER_WORKSPACE"] = str(other_workspace)
        changed_directory = "import os, sys; os.chdir(sys.argv[1]); os.execv(sys.executable, sys.argv[2:])"
        result = subprocess.run(
            [sys.executable, HOOK.with_name("agent-launch.py"), "--", sys.executable,
             "-c", changed_directory, other_workspace, sys.executable, HOOK, "stop"],
            env=self.env, cwd=self.directory, text=True, capture_output=True,
            input=json.dumps(self.codex),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.deliveries()[0][0], "scoped-profile")

    def test_worktree_outbox_is_pinned_to_its_configured_signer(self):
        self.env.pop("TIXOLOGY_PROFILE")
        attempt = self.invoke(TEST_WORKSPACE=self.workspace(), TEST_EXIT_STATUS="3")
        self.assertIn("pending", attempt.stderr)
        retry = self.invoke(mode="retry", TEST_WORKSPACE=self.workspace(public_key="b" * 64))
        self.assertNotEqual(retry.returncode, 0)
        self.assertEqual(len(self.deliveries()), 1)

    def test_unbound_or_wrong_project_fails_closed_before_delivery(self):
        self.env.pop("TIXOLOGY_PROFILE")
        for configuration in ("", self.workspace(project="another")):
            result = self.invoke(TEST_WORKSPACE=configuration)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(self.deliveries(), [])
            self.assertFalse(self.binding.with_suffix(".json.sqlite3").exists())
        no_binding = self.invoke(TIXOLOGY_TURN_BINDING="", TIXOLOGY_TURN_BINARY="unusable")
        self.assertEqual(no_binding.returncode, 0, no_binding.stderr)

    def test_explicit_pointer_can_select_profile_without_overriding_the_pin(self):
        pointer = self.directory / "identity.json"
        identity = {"profile": "pinned-profile", "public_key": "a" * 64}
        pointer.write_text(json.dumps(identity))
        self.env.pop("TIXOLOGY_PROFILE")
        options = {"TIXOLOGY_IDENTITY_FILE": str(pointer)}
        response = self.invoke(**options)
        self.assertEqual(response.returncode, 0, response.stderr)
        self.assertEqual(self.deliveries()[0][0], "pinned-profile")
        identity["public_key"] = "b" * 64
        pointer.write_text(json.dumps(identity))
        self.assertNotEqual(self.invoke(mode="retry", **options).returncode, 0)

    def test_opt_out_does_not_read_binding_or_call_tix(self):
        self.binding.unlink()
        response = self.invoke(TIXOLOGY_TURN_BINDING="")
        self.assertEqual(response.returncode, 0, response.stderr)
        self.assertEqual(self.deliveries(), [])


if __name__ == "__main__":
    unittest.main()
