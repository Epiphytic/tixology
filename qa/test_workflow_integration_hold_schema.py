"""Check the migration boundary for explicit integration hold evidence."""

import sqlite3
import unittest

from test_staged_approval_schema import BUILD, DIGEST, MIGRATIONS, seed_terminal_evidence, snapshot


class IntegrationHoldSchema(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.execute("PRAGMA foreign_keys = ON")
        for path in sorted(MIGRATIONS.glob("00[0-7][0-9]_*.sql")):
            self.migrate(path)

    def migrate(self, path):
        self.db.executescript("BEGIN IMMEDIATE;\n" + path.read_text() + "\nCOMMIT;")

    def upgrade(self):
        paths = list(MIGRATIONS.glob("0080_workflow_staged_integration_hold.sql"))
        self.assertEqual(len(paths), 1, "explicit hold storage must ship in schema 80")
        self.migrate(paths[0])

    def test_upgrade_preserves_legacy_evidence_and_profile_admission(self):
        seed_terminal_evidence(self.db)
        before = snapshot(self.db)
        self.upgrade()
        self.assertEqual(snapshot(self.db), before)
        self.assertEqual(self.db.execute("SELECT * FROM workflow_working_profiles").fetchall(), [(DIGEST, 0)])
        self.assertEqual(self.db.execute("PRAGMA foreign_key_check").fetchall(), [])
        self.assertEqual(self.db.execute(
            "SELECT * FROM workflow_working_integrator_observations",
        ).fetchall(), [])
        self.assertEqual(self.db.execute(
            "SELECT * FROM workflow_working_integration_hold_proofs",
        ).fetchall(), [])

    def test_legacy_digest_cannot_acquire_an_explicit_hold_sidecar(self):
        seed_terminal_evidence(self.db)
        self.upgrade()
        with self.assertRaisesRegex(sqlite3.IntegrityError, "requires exact qualified integration scope"):
            self.db.execute("""
                INSERT INTO workflow_working_integration_hold_proofs
                    (task_id, event_id, digest, work_revision, authorization_event_id,
                     approval_digest, lease_event_id, action, reason)
                VALUES ('task', 'attempt', ?, 1, 'approval', ?, 'claim', 'request', 'Pause')
            """, (DIGEST, "a" * 64))

    def test_both_held_destinations_use_direct_rework(self):
        self.upgrade()
        rows = self.db.execute("""
            SELECT from_state, to_state FROM workflow_working_role_transitions
            WHERE transition LIKE '%invalidate-%-integration-hold-head-transition'
            ORDER BY from_state
        """).fetchall()
        self.assertEqual(rows, [
            (BUILD + "integrating-hold-confirmed", BUILD + "rework-enrollment"),
            (BUILD + "integrating-hold-unconfirmed", BUILD + "rework-enrollment"),
        ])


if __name__ == "__main__":
    unittest.main()
