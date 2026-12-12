"""Verify coverage changes wake the affected dispatch queue within the write."""
from contextlib import closing
from pathlib import Path
import sqlite3
import unittest

MIGRATIONS = Path(__file__).resolve().parents[1] / "migrations"


class DispatchCoverageWake(unittest.TestCase):
    def test_coverage_changes_wake_only_the_covered_task(self):
        with closing(sqlite3.connect(":memory:")) as db:
            db.execute("PRAGMA foreign_keys = ON")
            for migration in sorted(MIGRATIONS.glob("[0-9]*.sql")):
                db.executescript(migration.read_text())

            # The signed coverage suites verify decision authority. Seed its
            # ledger directly here to isolate the queue's transaction boundary.
            for trigger in ("workflow_task_coverage_authority_guard", "workflow_task_coverage_decisions_guard"):
                db.execute(f"DROP TRIGGER {trigger}")
            for task in ("covered", "covering", "unrelated"):
                db.execute("INSERT INTO nodes (id, path, title, task_open) VALUES (?, ?, ?, 1)",
                           (task, f"/task/{task}/", task))
                db.executemany(
                    "INSERT INTO task_work_revisions (task_id, revision, author, recorded_at, content) "
                    "VALUES (?, ?, 'builder', 1, '{}')", ((task, 1), (task, 2)),
                )
                db.execute("INSERT INTO task_work_state (task_id, effective_revision) VALUES (?, 1)", (task,))
            db.execute(
                "INSERT INTO grants (id, issuer, recipient, tree, branch, actions, delegable, depth) "
                "VALUES ('review', 'root', 'reviewer', 'task', '/task/covered/', 32, 0, 1)"
            )
            db.execute(
                "INSERT INTO workflow_task_coverage_authority VALUES "
                "('review', 'covered', '/task/covered/', 'root', 'designation', 1)"
            )

            def decide(event, decision, previous):
                db.execute(
                    """INSERT INTO workflow_task_coverage_decisions (
                           event_id, covered_task_id, covering_task_id, covered_revision,
                           covering_revision, requirements, decision, previous_event_id, actor,
                           grant_id, lineage, idempotency_key, request_digest, recorded_at
                       ) VALUES (?, 'covered', 'covering', 1, 1, '["exact"]', ?, ?, 'reviewer',
                                 'review', '[{"id":"review","recipient":"reviewer"}]', ?, 'digest', 2)""",
                    (event, decision, previous, event),
                )

            def drain():
                return db.execute("DELETE FROM workflow_dispatch_dirty RETURNING task_id").fetchall()

            self.assertEqual(drain(), [])
            decide("reject", "reject", None)
            self.assertEqual(drain(), [])
            decide("reconsider", "reopen", "reject")
            self.assertEqual(drain(), [("covered",)])
            decide("approve", "approve", "reconsider")
            self.assertEqual(drain(), [("covered",)])
            decide("reopen", "reopen", "approve")
            self.assertEqual(drain(), [("covered",)])
            decide("reapprove", "approve", "reopen")
            self.assertEqual(drain(), [("covered",)])

            for task in ("covered", "covering", "unrelated"):
                expected = [] if task == "unrelated" else [("covered",)]
                db.execute("UPDATE task_work_state SET pending_revision = 2 WHERE task_id = ?", (task,))
                self.assertEqual(drain(), expected)
                db.execute("UPDATE task_work_state SET pending_revision = NULL WHERE task_id = ?", (task,))
                self.assertEqual(drain(), expected)
                db.execute("UPDATE task_work_state SET effective_revision = 2 WHERE task_id = ?", (task,))
                self.assertEqual(drain(), expected)
                db.execute("UPDATE task_work_state SET effective_revision = 1 WHERE task_id = ?", (task,))
                self.assertEqual(drain(), expected)

            db.execute("UPDATE nodes SET task_open = 0 WHERE id = 'unrelated'")
            self.assertEqual(drain(), [])
            db.execute("UPDATE nodes SET task_open = 0 WHERE id = 'covering'")
            self.assertEqual(drain(), [("covered",)])
