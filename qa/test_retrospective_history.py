import json
import sqlite3
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"integrations/native-pool"))
import retrospective_history as history


class Reader(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.actions = [dict(binding=dict(run_id="b"*32, task="task", project="p"),
                             event_id="private", cursor="c"*32, type="command_execution",
                             observed_at=9, received_at=10, payload=dict(command="private", exit_code=1))]
        self.scope = dict(project="p", origin="origin", public_key="key")
        self.status = "completed"
        self.failure = None
        self.expired = False

    def fetch(self, *args):
        if args[0] == "status":
            if self.failure == "denied":
                raise history.Gap("unavailable")
            return dict(id="task", status=self.status)
        if args[0] == "why":
            return dict(id="task", work_revision=1)
        if args[0] == "comments":
            if self.failure == "interrupt":
                raise TimeoutError()
            return dict(updates=[dict(task_id="task", sequence=5, recorded_at=10,
                                      kind="comment", comment="private")], cursor=5, next_cursor=5)
        if args[0] == "actions":
            if self.expired and "--after" in args:
                raise history.Gap("archived")
            return dict(actions=self.actions, next_cursor=self.actions[-1]["cursor"], has_more=False)
        if args[0] == "workflow":
            return dict(id="task", workflow=None)
        if args[0] == "review":
            return dict(task_id="task", state=None)
        return dict(task=dict(id="task"), revision=1, completion=dict(completed_at=11, generation="a"*64))

    def scan(self):
        return history.scan(self.db, self.scope, "task", self.fetch, pages=2)

    def test_repeat_late_interruption_and_scope(self):
        first = self.scan()
        self.assertIn("stalled", str(first["gaps"]))
        self.assertNotIn("private", json.dumps(first))
        self.assertEqual(first, self.scan())
        self.actions.append(dict(self.actions[0], event_id="late", observed_at=2, cursor="d"*32))
        self.failure = "interrupt"
        with self.assertRaises(TimeoutError):
            self.scan()
        self.failure = None
        self.assertEqual(len(self.scan()["events"]), len(first["events"])+1)
        self.expired = True
        self.assertIn("archived", str(self.scan()["gaps"]))
        self.failure = "denied"
        self.assertEqual(self.scan()["events"], [])
        self.assertIn("unavailable", str(self.scan()["gaps"]))

    def test_scope_isolation(self):
        self.scan()
        self.scope["public_key"] = "other"
        self.actions = [dict(self.actions[0], event_id="new", cursor="e"*32)]
        result = self.scan()
        self.assertEqual(sum(e["kind"] == "command_execution" for e in result["events"]), 1)

    def test_retained_attempts_and_detached_decision(self):
        self.actions = [dict(self.actions[0], type="run_end", event_id=name,
                             payload=dict(outcome=name)) for name in ("abandoned", "recovered", "interrupted")]
        def fetch(*args):
            if args[0] == "review":
                return dict(task_id="task", state="accepted", revision=1,
                            handoff_operation_id="private", generation="a"*64, evidence="private")
            return self.fetch(*args)
        result = history.scan(self.db, self.scope, "task", fetch)
        self.assertEqual({e["outcome"] for e in result["events"] if e["kind"] == "run_end"},
                         {"abandoned", "recovered", "interrupted"})
        self.assertEqual(result["detached"]["state"], "accepted")
        self.assertNotIn("private", str(result))
        self.assertIn("detached:missing_time", result["gaps"])

    def test_old_cursor_gap_persists(self):
        self.scan()
        self.expired = True
        self.scan()
        self.expired = False
        self.assertIn("actions:archived", self.scan()["gaps"])

    def test_missing_revision_does_not_discard_other_authorized_sources(self):
        self.scan()
        def fetch(*args):
            if args[0] == "request":
                raise history.Gap("unavailable")
            return self.fetch(*args)
        data = history.scan(self.db, self.scope, "task", fetch)
        self.assertIn("revision:unavailable", data["gaps"])
        self.assertEqual({e["source"] for e in data["events"]}, {"actions", "comments"})

    def test_gaps_and_gated_reviews(self):
        self.actions = [dict(self.actions[0], type="coverage_gap", payload={"reason":"private"})]
        def fetch(*args):
            if args[0] == "workflow":
                receipt = dict(task_id="task", attempt=2, work_revision=1, recorded_at=200)
                rows = [dict(receipt, event_id=t, transition="urn:review#"+t)
                        for t in ("approve-technical-with-gate-transition", "reject-task-transition", "private")]
                return dict(id="task", workflow={}, review_receipts=rows, receipts=[dict(receipt, event_id="accepted", transition="urn:review#approve-tix-transition")])
            return self.fetch(*args)
        data = history.scan(self.db, self.scope, "task", fetch)
        self.assertIn("actions:coverage_gap", data["gaps"])
        self.assertIn("review_receipts:unknown_transition", data["gaps"])
        self.assertIn("approve-technical-with-gate-transition", str(data))
        self.assertIn("reject-task-transition", str(data))
        self.assertIn("approve-tix-transition", str(data))
        self.assertNotIn("private", str(data))
