"""Test the staged approval migration with SQLite foreign keys enabled."""

from pathlib import Path
import sqlite3
import unittest


MIGRATIONS = Path(__file__).resolve().parents[1] / "migrations"
APPROVALS = "workflow_working_integration_authorizations"
PROOFS = "workflow_working_integration_proofs"
CLOSEOUTS = "workflow_working_closeouts"
TABLES = (APPROVALS, PROOFS, CLOSEOUTS)
DIGEST = "e6956f710f846024a1a2589a88be6bd6deda1c7f92a1be28163b4f3b5e24ab91"
BUILD = "https://tixology.dev/workflows/reviewed-build#"


def approval_keys(db):
    return {
        tuple(column[2] for column in db.execute("SELECT * FROM pragma_index_info(?)", (name,)))
        for _, name, unique, _, _ in db.execute("SELECT * FROM pragma_index_list(?)", (APPROVALS,))
        if unique
    }


def snapshot(db):
    return tuple(db.execute(f"SELECT * FROM {table} ORDER BY task_id").fetchall() for table in TABLES)


def schema(db):
    return db.execute("SELECT type, name, sql FROM sqlite_schema ORDER BY name").fetchall()


def seed_terminal_evidence(db):
    # Supply deterministic rows for the foreign key chain. The signed host test
    # verifies that the application can create the same chain with all guards active.
    triggers = db.execute("SELECT name, sql FROM sqlite_schema WHERE type = 'trigger'").fetchall()
    with db:
        db.execute("BEGIN")
        for name, _ in triggers:
            db.execute(f'DROP TRIGGER "{name}"')
        db.execute("INSERT INTO workflow_packages VALUES (?, 'reviewed-build', '0.5', '')", (DIGEST,))
        db.execute("INSERT INTO workflow_lifecycle_staged_admissions VALUES (?, '', '', '', '', '', '', 0)", (DIGEST,))
        db.execute("INSERT INTO nodes (id, path, title) VALUES ('task', '/task/example/', 'Example')")
        db.execute("INSERT INTO task_workflow_pins (task_id, digest, state) VALUES ('task', ?, ?)",
                   (DIGEST, BUILD + "done"))
        db.execute("INSERT INTO task_work_revisions (task_id, revision, author, recorded_at, content) VALUES ('task', 1, 'owner', 0, '{}')")
        db.execute("""INSERT INTO grants (id, issuer, recipient, tree, branch, actions, delegable, depth)
                      VALUES ('root', 'owner', 'owner', 'task', '/task/', 33, 1, 1)""")
        db.execute("""INSERT INTO grants (id, parent_id, issuer, recipient, tree, branch, actions, delegable, depth)
                      VALUES ('grant', 'root', 'owner', 'maintainer', 'task', '/task/example/', 33, 0, 2)""")
        db.execute("""INSERT INTO workflow_working_integration_authority VALUES
                      ('grant', 'task', 'maintainer', 'owner', 'designation', 0)""")
        db.execute("""INSERT INTO workflow_working_role_leases VALUES
                      ('task', ?, 1, ?, 1, 'integrator', 'grant', 'claim', 1, 10)""",
                   (BUILD + "integrator", DIGEST))
        for sequence, event in enumerate(("start", "merge", "closeout"), 3):
            db.execute("""INSERT INTO workflow_working_role_events
                          (task_id, sequence, digest, work_revision, transition, from_state, to_state,
                           actor, grant_id, event_id, request_id, request_digest, recorded_at)
                          VALUES ('task', ?, ?, 1, ?, '', '', 'actor', 'grant', ?, ?, 'digest', 2)""",
                       (sequence, DIGEST, BUILD + event + "-transition", event, event))
        for artifact in ("artifact", "replacement"):
            db.execute("""INSERT INTO workflow_working_artifacts VALUES
                          ('task', ?, 'start', 1, 'builder', ?, ?, ?, 1, 'x', 1)""",
                       (artifact, "a" * 40, "b" * 40, "c" * 64))
        for event, role, ontology in (("ontology", "ontology-reviewer", None),
                                      ("technical", "technical-reviewer", "ontology")):
            db.execute("""INSERT INTO workflow_working_reviews VALUES
                          ('task', ?, 'artifact', ?, 1, ?, 'reviewer', 'grant', '[]',
                           'approve', '', '', '', 'fixture', 1)""", (event, ontology, BUILD + role))
        db.execute(f"""INSERT INTO {APPROVALS} VALUES
                       ('task', 1, 'approval', 'artifact', 'ontology', 'technical', 'maintainer',
                        'grant', '[{{"id": "grant"}}, {{"id": "root"}}]', 'prior-key', 'request-hash',
                        ?, '{{ "original": true }}', 1)""", ("a" * 64,))
        db.execute(f"INSERT INTO {PROOFS} VALUES ('task', 'merge', 'approval', ?, 'claim', '{{ }}')",
                   ("a" * 64,))
        db.execute("""INSERT INTO workflow_handoff_notifications
                      (task_id, workflow_digest, attempt, work_revision, transition, from_state, to_state,
                       actor, request_id, event_id, recorded_at)
                      VALUES ('task', ?, 1, 1, ?, '', '', 'actor', 'closeout', 'closeout', 2)""",
                   (DIGEST, BUILD + "closeout-transition"))
        db.execute(f"""INSERT INTO {CLOSEOUTS} VALUES
                      ('task', 'closeout', 'merge', ?, 'claim', 1, 'merge-sha', 'head-sha', '{{ }}')""",
                   ("a" * 64,))
        for _, sql in triggers:
            db.execute(sql)


class StagedApprovalSchema(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.execute("PRAGMA foreign_keys = ON")
        for sql in sorted(MIGRATIONS.glob("[0-9]*.sql")):
            if int(sql.name[:4]) <= 68:
                self.db.executescript(sql.read_text())
        seed_terminal_evidence(self.db)
        self.before = snapshot(self.db)
        self.assertEqual(self.db.execute("PRAGMA foreign_key_check").fetchall(), [])

    def migrate(self, trailer=""):
        migration = "".join(path.read_text() for path in MIGRATIONS.glob("0069_*.sql"))
        self.db.executescript("BEGIN IMMEDIATE;\n" + migration + trailer + "\nCOMMIT;")

    def test_changed_head_upgrade_preserves_settled_evidence(self):
        self.migrate()
        migration = "".join(path.read_text() for path in MIGRATIONS.glob("0070_*.sql"))
        self.db.executescript("BEGIN IMMEDIATE;\n" + migration + "\nCOMMIT;")
        self.assertEqual(self.db.execute(
            "SELECT from_state, to_state, lease_rule FROM workflow_working_role_transitions WHERE transition = ?",
            (BUILD + "invalidate-integration-head-transition",),
        ).fetchall(), [(BUILD + "integrating", BUILD + "rework-enrollment", "invalidation")])
        self.assertEqual(snapshot(self.db), self.before)
        self.assertEqual(self.db.execute("PRAGMA foreign_key_check").fetchall(), [])

    def test_integrator_successor_upgrade_preserves_settled_evidence(self):
        self.migrate()
        for sql in sorted(MIGRATIONS.glob("007[012]_*.sql")):
            self.db.executescript("BEGIN IMMEDIATE;\n" + sql.read_text() + "\nCOMMIT;")
        self.assertEqual(self.db.execute(
            "SELECT to_state, lease_rule FROM workflow_working_role_transitions "
            "WHERE transition = ? AND from_state = ?",
            (BUILD + "claim-integration-transition", BUILD + "integrating"),
        ).fetchall(), [(BUILD + "integrating", "claim")])
        self.assertEqual(self.db.execute("SELECT * FROM workflow_working_integrator_predecessors").fetchall(), [])
        self.assertEqual(snapshot(self.db), self.before)
        self.assertEqual(self.db.execute("PRAGMA foreign_key_check").fetchall(), [])

    def test_preserve_referenced_evidence_and_guard_replacement(self):
        before_schema = schema(self.db)
        self.assertIn(("task_id",), approval_keys(self.db))
        self.migrate()
        self.assertEqual(approval_keys(self.db), {
            ("task_id", "artifact_event_id"), ("event_id",), ("task_id", "event_id", "approval_digest"),
        })
        self.assertEqual(
            [row for row in schema(self.db) if row[0] != "index" and row[1] != APPROVALS],
            [row for row in before_schema if row[0] != "index" and row[1] != APPROVALS],
        )
        self.assertEqual(snapshot(self.db), self.before)
        self.assertEqual(self.db.execute("PRAGMA foreign_keys").fetchone(), (1,))
        self.assertEqual(self.db.execute("PRAGMA defer_foreign_keys").fetchone(), (0,))
        self.assertEqual(self.db.execute("PRAGMA foreign_key_check").fetchall(), [])
        self.assertEqual(self.db.execute("SELECT event_id FROM workflow_working_request_keys "
                                         "WHERE task_id = 'task' AND request_id = 'prior-key'").fetchall(),
                         [("approval",)])

        with self.assertRaisesRegex(sqlite3.IntegrityError, "requires the current reviewed artifact"):
            with self.db:
                self.db.execute(f"""INSERT INTO {APPROVALS}
                    SELECT task_id, work_revision, 'new-event', 'replacement', ontology_event_id,
                           technical_event_id, actor, grant_id, authority_lineage, 'new-key',
                           request_digest, approval_digest, receipt, recorded_at
                    FROM {APPROVALS}""")
        for table in TABLES:
            with self.assertRaisesRegex(sqlite3.IntegrityError, "is immutable"):
                with self.db:
                    self.db.execute(f"DELETE FROM {table}")
        self.assertEqual(snapshot(self.db), self.before)

    def test_failed_migration_rolls_back_ddl_and_evidence(self):
        before_schema = schema(self.db)
        with self.assertRaisesRegex(sqlite3.IntegrityError, "is immutable"):
            self.migrate(f"\nDELETE FROM {APPROVALS};")
        self.db.rollback()
        self.assertEqual(schema(self.db), before_schema)
        self.assertEqual(snapshot(self.db), self.before)
        self.assertEqual(self.db.execute("PRAGMA foreign_key_check").fetchall(), [])
        self.migrate()
        self.assertIn(("task_id", "artifact_event_id"), approval_keys(self.db))
        self.assertEqual(snapshot(self.db), self.before)


if __name__ == "__main__":
    unittest.main()
