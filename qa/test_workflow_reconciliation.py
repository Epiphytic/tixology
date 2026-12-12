"""Exercise restart, transient failures and CAS classification for the preview ledger."""
from contextlib import closing
from hashlib import sha256
import importlib.util
import json
import sys
from types import SimpleNamespace
from unittest.mock import patch
from pathlib import Path
import sqlite3
from subprocess import TimeoutExpired
from tempfile import TemporaryDirectory
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "deploy/workflow-reconcile.py"
spec = importlib.util.spec_from_file_location("workflow_reconciliation", SCRIPT)
reconcile = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reconcile)

DIGEST = "9" * 64
INTEGRATING = "https://tixology.dev/workflows/reviewed-build#integrating"


def row(task, revision=1):
    return {"task": task, "revision": revision, "workflow_digest": DIGEST, "state": INTEGRATING}


class PreviewLedger(unittest.TestCase):
    def test_retry_identical_snapshot_and_restart_after_committed_cursor(self):
        with TemporaryDirectory() as temp:
            path = Path(temp) / "ledger.sqlite3"
            inventory = [row("a"), row("b"), row("c")]
            seen = []

            def read(task):
                seen.append(task)
                if task == "b" and seen.count("b") == 1:
                    raise RuntimeError("transient")
                return {"workflow": {"state": INTEGRATING, "digest": DIGEST},
                        "work_revision": 2 if task == "c" else 1, "receipts": []}

            def step():
                return reconcile.scan(path, "https://example.test", "project", "fixture", inventory, 2, read)

            with self.assertRaises(RuntimeError):
                step()
            page = step()
            self.assertEqual(seen, ["a", "b", "b", "c"])
            self.assertEqual(page["cursor"], 0)
            self.assertEqual(page["changed"], 2)
            self.assertEqual([r["status"] for r in page["observations"]],
                             ["investigate_missing_evidence", "stale"])
            first = step()
            second = step()
            self.assertEqual(first["changed"] + second["changed"], 0)
            with closing(sqlite3.connect(path)) as db:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM observations").fetchone()[0], 3)
            with self.assertRaises(ValueError):
                reconcile.scan(path, "https://different.test", "project", "fixture", inventory, 2, read)

    def test_cli_page_all_and_interval(self):
        with TemporaryDirectory() as temp:
            path = Path(temp)
            inventory = path / "inventory.json"
            inventory.write_text(json.dumps({"inventory_id": "run", "items": [row(t) for t in "abc"]}))
            argv = ["reconcile", "--origin", "https://example.test", "--project", "project",
                    "--inventory", str(inventory), "--ledger", str(path / "ledger"),
                    "--page-size", "1"]

            def invoke(extra, expected, interval=False):
                with (patch.object(sys, "argv", argv + extra),
                      patch.object(reconcile, "run", return_value=SimpleNamespace(
                          returncode=0, stdout=b"a" * 64)),
                      patch.object(reconcile, "read_workflow", return_value=None),
                      patch("builtins.print") as output,
                      patch.object(reconcile, "sleep", side_effect=KeyboardInterrupt) as pause):
                    if interval:
                        with self.assertRaises(KeyboardInterrupt):
                            reconcile.main()
                        pause.assert_called_once_with(5)
                    else:
                        reconcile.main()
                    self.assertEqual([json.loads(call.args[0])["cursor"] for call in output.call_args_list],
                                     expected)

            invoke([], [1])
            invoke(["--all"], [2, 0])
            invoke(["--all"], [1, 2, 0])
            invoke(["--interval", "5"], [1], interval=True)

    def test_signed_read_timeout_is_reported_as_resumable(self):
        with patch.object(reconcile, "run", side_effect=TimeoutExpired("fixture", 30)):
            with self.assertRaisesRegex(RuntimeError, "timed out for inventory entry task; rerun to resume"):
                reconcile.read_workflow("tix", "https://example.test", "project", "task")

    def test_only_node_not_found_is_a_skipped_item(self):
        def read(stderr):
            with patch.object(reconcile, "run", return_value=SimpleNamespace(returncode=1, stderr=stderr)):
                return reconcile.read_workflow("tix", "https://example.test", "project", "task")

        self.assertIsNone(read(b'tix: HTTP 404 Not Found\n{"error":"node not found"}\n'))
        with self.assertRaises(RuntimeError):
            read(b'tix: HTTP 404 Not Found\n{"error":"route not found"}\n')

    def test_legacy_inventory_requires_digest_and_exact_evidence_overlay(self):
        raw = b'[{"id":"frozen","status":"open","ready":false,"depends_on":[]}]'
        digest = sha256(raw).hexdigest()
        with self.assertRaises(ValueError):
            reconcile.frozen_manifest(raw, "frozen-run", "a" * 64, [])
        result = reconcile.frozen_manifest(raw, "frozen-run", digest, [])
        self.assertEqual(result, [dict(task="frozen")])
        evidence = {**row("frozen"), "required_event": "b" * 64, "sequence": 7}
        self.assertEqual(reconcile.frozen_manifest(raw, "frozen-run", digest, [evidence]), [evidence])
        with self.assertRaises(ValueError):
            reconcile.frozen_manifest(raw, "frozen-run", digest, [row("outside")])

    def test_full_cycle_concurrency_cannot_overwrite_an_observation(self):
        with TemporaryDirectory() as temp:
            path = Path(temp) / "ledger.sqlite3"
            args = (path, "https://example.test", "project", "fixture", [row("a")], 1)

            def newer(_):
                return {"workflow": {"state": INTEGRATING, "digest": DIGEST}, "work_revision": 2}

            def older(task):
                reconcile.scan(*args, newer)
                return {"workflow": {"state": INTEGRATING, "digest": DIGEST}, "work_revision": 1}

            with self.assertRaises(RuntimeError):
                reconcile.scan(*args, older)
            with closing(sqlite3.connect(path)) as db:
                self.assertIn('"revision":2', db.execute("SELECT result FROM observations").fetchone()[0])

    def test_authorization_and_evidence_are_not_inferred(self):
        receipt = {"event_id": "b" * 64, "sequence": 8, "to_state": INTEGRATING,
                   "work_revision": 1, "workflow_digest": DIGEST}
        view = {"workflow": {"state": INTEGRATING, "digest": DIGEST}, "work_revision": 1,
                "receipts": [receipt]}
        record = {**row("candidate"), "required_event": receipt["event_id"]}
        self.assertEqual(reconcile.classify(record, view)["status"], "preview_match")
        self.assertEqual(reconcile.classify({**record, "required_event": "c" * 64}, view)["status"],
                         "investigate_missing_evidence")
        self.assertEqual(reconcile.classify(record, None)["status"], "skipped_unavailable")
        with self.assertRaises(ValueError):
            reconcile.check_inventory([record, record])


if __name__ == "__main__":
    unittest.main()
